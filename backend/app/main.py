from contextlib import asynccontextmanager
from html import escape
import json
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, HTMLResponse, FileResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.trustedhost import TrustedHostMiddleware
from . import config, auth, inventory, operations, reporting
from .database import migrate, session, one

@asynccontextmanager
async def lifespan(app):
    migrate()
    yield

app=FastAPI(title="Sentinel ZT Security Platform",version="1.0.0",description="Local, defensive Zero Trust assessment and operations API. Azure/Entra inputs are simulated or imported.",docs_url=None,redoc_url=None,lifespan=lifespan)
app.add_middleware(TrustedHostMiddleware,allowed_hosts=["localhost","127.0.0.1","testserver"])
@app.exception_handler(RequestValidationError)
async def validation_error(request, exc):
    return JSONResponse(status_code=422,content={"detail":[{"loc":list(error["loc"]),"msg":error["msg"],"type":error["type"]} for error in exc.errors()]})


@app.middleware("http")
async def security_headers(request:Request, call_next):
    origin=request.headers.get("origin")
    if origin and origin not in config.ALLOWED_ORIGINS:
        response=JSONResponse({"detail":"Origin not permitted"},status_code=403)
    elif request.headers.get("sec-fetch-site")=="cross-site" and request.method not in ("GET","HEAD","OPTIONS"):
        response=JSONResponse({"detail":"Cross-site mutation rejected"},status_code=403)
    elif request.method not in ("GET","HEAD","OPTIONS") and request.headers.get("content-length","").isdigit() and int(request.headers["content-length"])>1_048_576:
        response=JSONResponse({"detail":"Request exceeds 1 MiB"},status_code=413)
    else:
        response=await call_next(request)
    response.headers["X-Content-Type-Options"]="nosniff"
    response.headers["X-Frame-Options"]="DENY"
    response.headers["Referrer-Policy"]="no-referrer"
    response.headers["Permissions-Policy"]="camera=(), microphone=(), geolocation=()"
    response.headers["Content-Security-Policy"]="default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
    if config.COOKIE_SECURE:
        response.headers["Strict-Transport-Security"]="max-age=31536000"
    if request.url.path.startswith(("/api","/docs","/openapi")): response.headers["Cache-Control"]="no-store"
    return response

@app.get("/api/health",tags=["Health"])
def health():
    with session() as db:
        initialized=bool(one(db,"SELECT id FROM users LIMIT 1"))
    return {"status":"ok","initialized":initialized,"mode":"local-lab"}

for router in (auth.router,inventory.router,operations.router,reporting.router):
    app.include_router(router)

@app.get("/docs",include_in_schema=False,response_class=HTMLResponse)
def docs():
    schema=app.openapi()
    body=["<!doctype html><html lang='en'><meta charset='UTF-8'><title>Sentinel API</title><style>body{font:16px system-ui;max-width:1000px;margin:32px auto;padding:16px;color:#163048}code{color:#12756b}li{margin:12px}a{color:#0969a9}</style><h1>Sentinel ZT API reference</h1><p>Offline route reference. JSON request and response schemas: <a href='/openapi.json'>OpenAPI document</a>. Authenticate using the console cookie; mutations require X-CSRF-Token.</p>"]
    for path,methods in schema["paths"].items():
        body.append("<h3>"+escape(path)+"</h3><ul>")
        for method,operation in methods.items():
            body.append("<li><code>"+escape(method.upper())+"</code> "+escape(operation.get("summary",""))+"</li>")
        body.append("</ul>")
    return HTMLResponse("".join(body)+"</html>")

# Static production UI on the same origin; development uses Vite proxy.
if (config.FRONTEND_DIST/"assets").is_dir():
    app.mount("/assets",StaticFiles(directory=config.FRONTEND_DIST/"assets"),name="frontend-assets")

@app.get("/",include_in_schema=False)
def index():
    file=config.FRONTEND_DIST/"index.html"
    if file.is_file():
        return FileResponse(file,headers={"Cache-Control":"no-cache"})
    return HTMLResponse("<h1>Sentinel ZT API is running</h1><p>Build the React frontend or use its development server. <a href='/docs'>API documentation</a></p>")
