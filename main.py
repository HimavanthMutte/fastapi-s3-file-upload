import sqlite3
import uuid
from typing import Annotated

import jwt
from fastapi import Depends, FastAPI, File, HTTPException, Request, UploadFile, status
from pwdlib import PasswordHash
from pydantic import BaseModel, Field

from database import get_db, init_db
from s3_service import (
    MAX_FILE_SIZE_BYTES,
    MAX_FILE_SIZE_MB,
    delete_file_from_s3,
    detect_image_type,
    generate_presigned_url,
    upload_file_to_s3,
)

app = FastAPI()
password_hash = PasswordHash.recommended()
init_db()


class RegisterRequest(BaseModel):
    username: Annotated[str, Field(min_length=3, max_length=50)]
    email: Annotated[str, Field(min_length=5, max_length=100, pattern=r"^[^@]+@[^@]+\.[^@]+$")]
    password: Annotated[str, Field(min_length=6, max_length=100)]


class LoginRequest(BaseModel):
    username: str
    password: str


@app.post("/register", status_code=status.HTTP_201_CREATED)
def register_user(request: RegisterRequest):
    hashed_password = password_hash.hash(request.password)
    with get_db() as conn:
        cursor = conn.cursor()
        try:
            cursor.execute(
                "INSERT INTO users (username, email, password) VALUES (?, ?, ?)",
                (request.username, request.email, hashed_password),
            )
            conn.commit()
            user_id = cursor.lastrowid
        except sqlite3.IntegrityError:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="User with this username or email already exists",
            )

    return {
        "message": "User registered successfully",
        "user_id": user_id,
        "username": request.username,
        "email": request.email,
    }


@app.post("/login")
def login_user(request: LoginRequest):
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT id, username, email, password FROM users WHERE username = ?", (request.username,))
        user = cursor.fetchone()

    if not user or not password_hash.verify(request.password, user["password"]):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password",
        )

    payload = {"user_id": user["id"], "username": user["username"], "email": user["email"]}
    token = jwt.encode(payload, "MY_SECRET", algorithm="HS256")
    return {"access_token": token, "token_type": "bearer"}


def token_extract(request: Request):
    auth_header = request.headers.get("Authorization")
    if not auth_header:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authorization header is missing",
        )

    parts = auth_header.split()
    if len(parts) != 2 or parts[0].lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid Authorization header format. Expected 'Bearer <token>'",
        )

    token = parts[1]
    try:
        payload = jwt.decode(token, "MY_SECRET", algorithms=["HS256"])
        request.state.user = payload
        return payload
    except jwt.ExpiredSignatureError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token has expired",
        )
    except jwt.InvalidTokenError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token",
        )


def verify_user_access(user_id: int, current_user: dict):
    if current_user.get("user_id") != user_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Not authorized to access this user's files",
        )


@app.post("/user/{userID}/files", status_code=status.HTTP_201_CREATED)
async def upload_file(
    userID: int,
    file: UploadFile = File(...),
    current_user: dict = Depends(token_extract),
):
    verify_user_access(userID, current_user)

    content = await file.read()
    if not content:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Empty file")

    if len(content) > MAX_FILE_SIZE_BYTES:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"File size exceeds the {MAX_FILE_SIZE_MB} MB limit",
        )

    detected_type = detect_image_type(content)
    if not detected_type:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid file type. Only image files are allowed",
        )

    filename = file.filename or "image"
    s3_key = f"users/{userID}/{uuid.uuid4()}_{filename}"
    upload_file_to_s3(content, s3_key, detected_type)

    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "INSERT INTO files (user_id, filename, content_type, size, s3_key) VALUES (?, ?, ?, ?, ?)",
            (userID, filename, detected_type, len(content), s3_key),
        )
        conn.commit()
        file_id = cursor.lastrowid

    return {
        "id": file_id,
        "user_id": userID,
        "filename": filename,
        "content_type": detected_type,
        "size": len(content),
        "s3_key": s3_key,
    }


@app.get("/user/{userID}/files")
def list_user_files(userID: int, current_user: dict = Depends(token_extract)):
    verify_user_access(userID, current_user)

    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT id, filename, content_type, size, s3_key, created_at FROM files WHERE user_id = ?",
            (userID,),
        )
        rows = cursor.fetchall()

    return {"files": [dict(row) for row in rows]}


@app.get("/user/{userID}/files/{fileID}")
def view_file(userID: int, fileID: int, current_user: dict = Depends(token_extract)):
    verify_user_access(userID, current_user)

    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT id, filename, content_type, size, s3_key, created_at FROM files WHERE id = ? AND user_id = ?",
            (fileID, userID),
        )
        file_row = cursor.fetchone()

    if not file_row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="File not found")

    url = generate_presigned_url(file_row["s3_key"], download=False)
    return {"file": dict(file_row), "url": url}


@app.get("/user/{userID}/files/{fileID}/download")
def download_file(userID: int, fileID: int, current_user: dict = Depends(token_extract)):
    verify_user_access(userID, current_user)

    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT id, filename, s3_key FROM files WHERE id = ? AND user_id = ?",
            (fileID, userID),
        )
        file_row = cursor.fetchone()

    if not file_row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="File not found")

    url = generate_presigned_url(file_row["s3_key"], download=True, filename=file_row["filename"])
    return {"filename": file_row["filename"], "download_url": url}


@app.delete("/user/{userID}/files/{fileID}")
def delete_file(userID: int, fileID: int, current_user: dict = Depends(token_extract)):
    verify_user_access(userID, current_user)

    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT id, s3_key FROM files WHERE id = ? AND user_id = ?",
            (fileID, userID),
        )
        file_row = cursor.fetchone()

        if not file_row:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="File not found")

        delete_file_from_s3(file_row["s3_key"])
        cursor.execute("DELETE FROM files WHERE id = ? AND user_id = ?", (fileID, userID))
        conn.commit()

    return {"message": "File deleted successfully"}
