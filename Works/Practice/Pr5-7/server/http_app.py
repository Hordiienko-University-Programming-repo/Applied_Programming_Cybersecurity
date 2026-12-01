from fastapi import FastAPI
from pydantic import BaseModel, Field

app = FastAPI(title="HTTP Demo")


class EchoIn(BaseModel):
    msg: str = Field(min_length=1, max_length=65536)


@app.get("/health")
def health():
    return {"ok": True}


@app.post("/echo-http")
def echo_http(data: EchoIn):
    return {"echo": data.msg}

