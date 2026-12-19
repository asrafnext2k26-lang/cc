from __future__ import annotations
import os
from app import create_app

app = create_app()

if __name__ == "__main__":
    host = app.config.get("RUN_HOST", os.getenv("HOST", "127.0.0.1"))
    port = int(app.config.get("RUN_PORT", os.getenv("PORT", "5000")))
    debug = bool(app.config.get("RUN_DEBUG", os.getenv("FLASK_DEBUG", "0") == "1"))
    print("\nTOTTHO Admin Control URL:", f"http://127.0.0.1:{port}" + app.config["ADMIN_BASE_PATH"])
    print("Admin first setup is local-only. Once the first Admin is created, Admin login is required.")
    print("Keep the Admin URL private; an unguessable URL is not a replacement for authentication.\n")
    app.run(host=host, port=port, debug=debug)
