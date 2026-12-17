import uvicorn

if __name__ == "__main__":
    uvicorn.run("cercle.app:app", host="127.0.0.1", port=8088, reload=False, ws="none")
