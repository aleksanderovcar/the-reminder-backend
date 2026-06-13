import os
import json
import sqlite3
import hashlib
import hmac
import binascii
from datetime import datetime, timedelta

from fastapi import FastAPI, Depends, HTTPException, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import OAuth2PasswordRequestForm, OAuth2PasswordBearer
from jose import jwt, JWTError
from pydantic import BaseModel

SECRET_KEY = os.environ.get("REMINDER_SECRET_KEY", "dev-secret-change-me")
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_DAYS = 30
PBKDF2_ITERATIONS = 260000

DB_PATH = "/data/reminder.db" if os.path.isdir("/data") else os.path.join(os.path.dirname(os.path.abspath(__file__)), "reminder.db")

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="login")


def hash_password(password: str) -> str:
    salt = os.urandom(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, PBKDF2_ITERATIONS)
    return f"{binascii.hexlify(salt).decode()}${binascii.hexlify(dk).decode()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        salt_hex, dk_hex = stored.split("$")
    except ValueError:
        return False
    salt = binascii.unhexlify(salt_hex)
    expected = binascii.unhexlify(dk_hex)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, PBKDF2_ITERATIONS)
    return hmac.compare_digest(dk, expected)

app = FastAPI(title="The Reminder Sync API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()
    conn.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT UNIQUE NOT NULL,
            hashed_password TEXT NOT NULL,
            data TEXT NOT NULL DEFAULT '{}',
            updated_at TEXT NOT NULL
        )
    """)
    conn.commit()
    conn.close()


init_db()


# ---------------- Schemas ----------------
class UserCreate(BaseModel):
    email: str
    password: str


class DataPayload(BaseModel):
    data: dict
    updated_at: str | None = None


# ---------------- Auth helpers ----------------
def create_access_token(email: str) -> str:
    expire = datetime.utcnow() + timedelta(days=ACCESS_TOKEN_EXPIRE_DAYS)
    return jwt.encode({"sub": email, "exp": expire}, SECRET_KEY, algorithm=ALGORITHM)


def get_current_user(token: str = Depends(oauth2_scheme)) -> sqlite3.Row:
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid or expired token",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        email = payload.get("sub")
        if email is None:
            raise credentials_exception
    except JWTError:
        raise credentials_exception

    conn = get_db()
    user = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
    conn.close()
    if user is None:
        raise credentials_exception
    return user


# ---------------- Routes ----------------
@app.post("/register")
def register(user: UserCreate):
    conn = get_db()
    existing = conn.execute("SELECT id FROM users WHERE email = ?", (user.email,)).fetchone()
    if existing:
        conn.close()
        raise HTTPException(status_code=400, detail="Email already registered")

    hashed = hash_password(user.password)
    conn.execute(
        "INSERT INTO users (email, hashed_password, data, updated_at) VALUES (?, ?, ?, ?)",
        (user.email, hashed, "{}", datetime.utcnow().isoformat()),
    )
    conn.commit()
    conn.close()
    token = create_access_token(user.email)
    return {"access_token": token, "token_type": "bearer"}


@app.post("/login")
def login(form_data: OAuth2PasswordRequestForm = Depends()):
    conn = get_db()
    user = conn.execute("SELECT * FROM users WHERE email = ?", (form_data.username,)).fetchone()
    conn.close()
    if not user or not verify_password(form_data.password, user["hashed_password"]):
        raise HTTPException(status_code=400, detail="Incorrect email or password")
    token = create_access_token(user["email"])
    return {"access_token": token, "token_type": "bearer"}


@app.get("/data")
def get_data(current_user: sqlite3.Row = Depends(get_current_user)):
    return {
        "data": json.loads(current_user["data"]),
        "updated_at": current_user["updated_at"],
    }


@app.put("/data")
def put_data(payload: DataPayload, current_user: sqlite3.Row = Depends(get_current_user)):
    now = datetime.utcnow().isoformat()
    conn = get_db()
    conn.execute(
        "UPDATE users SET data = ?, updated_at = ? WHERE email = ?",
        (json.dumps(payload.data), now, current_user["email"]),
    )
    conn.commit()
    conn.close()
    return {"status": "ok", "updated_at": now}


@app.get("/")
def root():
    return {"status": "The Reminder Sync API is running"}
