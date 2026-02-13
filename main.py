from fastapi import FastAPI, Depends
from fastapi.security import OAuth2PasswordBearer
from supabase import create_client
import os
from dotenv import load_dotenv
from pydantic import BaseModel, EmailStr
from typing import Literal, Dict, Any, cast, Annotated
import jwt
from pwdlib import PasswordHash

load_dotenv()

URL = str(os.getenv("URL"))
KEY = str(os.getenv("KEY"))
JWT_KEY = str(os.getenv("JWT_KEY"))

app = FastAPI()
supabase = create_client(URL, KEY)
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="token")

class user(BaseModel):
	name: str
	email: EmailStr
	phone: str
	password: str
	role: Literal["driver", "client", "admin"]

class loginuser(BaseModel):
    email: EmailStr
    password: str

class package(BaseModel):
	client_id: int
	origin_address: str
	destination_address: str
	description: str
	img : str
	status: Literal["waiting", "taken", "delivered"]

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

def current_user(token: Annotated[str, Depends(oauth2_scheme)]):
    tmp = jwt.decode(token, JWT_KEY, algorithms=["HS256"])
    username = tmp.get("email")
    if not username:
        return None
    return supabase.table("users").select("*").eq("email", username).single().execute()

@app.post("/signup")
def signup(usr: user):
	usr.password = hash_password(usr.password)
	supabase.table("users").insert(usr.model_dump()).execute()
	token = create_token(usr)
	return {"token": token}

@app.post("/login")
def login(usr: loginuser):
	usrdb = supabase.table("users").select("*").eq("email", usr.email).single().execute()
	usrdb = cast(Dict[str, Any], usrdb.data)

	if not usrdb:
		return {"error": "User not found"}
    
	if not verify_password(usr.password, usrdb["password"]):
		return {"error": "Incorrect password"}

	token = create_token(user(
        name=usrdb["name"],
        email=usrdb["email"],
        phone=usrdb["phone"],
        password=usrdb["password"],
        role=usrdb["role"]
    ))
	return {"token": token}

@app.post("/new_delivery")
def new(pkg: package, token: str = Depends(oauth2_scheme)):
	usr = current_user(token)
	usr = cast(Dict[str, Any], usr.data)
	if usr["role"] == "client":
		supabase.table("packages").insert(pkg.model_dump()).execute()
		return {"message": "package created successfully"}
	else:
		return None    