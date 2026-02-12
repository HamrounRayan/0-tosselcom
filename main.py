from fastapi import FastAPI
from supabase import create_client
import os
from dotenv import load_dotenv
from pydantic import BaseModel, EmailStr
from typing import Literal
import jwt
from pwdlib import PasswordHash

load_dotenv()

URL = str(os.getenv("URL"))
KEY = str(os.getenv("KEY"))
JWT_KEY = str(os.getenv("JWT_KEY"))

app = FastAPI()
supabase = create_client(URL, KEY)

class user(BaseModel):
	name: str
	email: EmailStr
	phone: str
	password: str
	role: Literal["driver", "client", "admin"]

def hash_password(password):
    return PasswordHash.recommended().hash(password)

def verify_password(plain_password, hashed_password):
    return PasswordHash.recommended().verify(plain_password, hashed_password)

def create_token(usr: user):
	tmp = {
		"email": usr.email,
		"role": usr.role
	}
	return jwt.encode(tmp, JWT_KEY , "HS256")

@app.post("/signup")
def signup(usr: user):
	usr.password = hash_password(usr.password)
	supabase.table("users").insert(usr.model_dump()).execute()
	token = create_token(usr)
	return {"token": token}