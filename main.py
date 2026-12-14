from typing import Annotated
import jwt
from fastapi import FastAPI, HTTPException, status
from pwdlib import PasswordHash
from pydantic import BaseModel, Field

app = FastAPI()
password_hash = PasswordHash.recommended()

users = []


class RegisterRequest(BaseModel):
    username: Annotated[str, Field(min_length=3, max_length=50)]
    email: Annotated[str, Field(min_length=5, max_length=100)]
    password: Annotated[str, Field(min_length=6, max_length=100)]


@app.post("/register", status_code=status.HTTP_201_CREATED)
def register_user(request: RegisterRequest):
    for user in users:
        if user["username"] == request.username or user["email"] == request.email:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="User with this username or email already exists",
            )

    user_data = request.model_dump()
    user_data["password"] = password_hash.hash(request.password)
    users.append(user_data)
    return {"message": "User registered successfully", "username": request.username, "email": request.email}


class LoginRequest(BaseModel):
    username: Annotated[str, Field(min_length=3, max_length=50)]
    password: Annotated[str, Field(min_length=6, max_length=100)]


@app.post("/login")
def login_user(request: LoginRequest):
    for user in users:
        if user["username"] == request.username and password_hash.verify(request.password, user["password"]):
            payload = {"username": user["username"], "email": user["email"]}
            token = jwt.encode(payload, "MY_SECRET", algorithm="HS256")
            return {"access_token": token, "token_type": "bearer"}

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid username or password",
    )
