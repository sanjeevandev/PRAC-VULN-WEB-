"""Modular vulnerability loader for Northstar Supply Co.

Future chapters register their ChapterModule instances here. Existing Phase 1 & Phase 2
routes continue running without modification so vulnerabilities coexist cleanly.
"""

from flask import Flask
from app.modules.base import ChapterModule
from app.modules.ch02_browser_security import MODULE as CH02_MODULE
from app.modules.ch03_authentication import MODULE as CH03_MODULE
from app.modules.ch04_session_management import MODULE as CH04_MODULE
from app.modules.ch05_authorization import MODULE as CH05_MODULE
from app.modules.ch07_injection import MODULE as CH07_MODULE
from app.modules.ch08_xss import MODULE as CH08_MODULE
from app.modules.ch09_csrf import MODULE as CH09_MODULE
from app.modules.ch10_file_handling import MODULE as CH10_MODULE
from app.modules.ch11_ssrf import MODULE as CH11_MODULE
from app.modules.ch13_deserialization import MODULE as CH13_MODULE
from app.modules.ch16_api_security import MODULE as CH16_MODULE
from app.modules.ch24_misconfiguration import MODULE as CH24_MODULE

REGISTERED_MODULES: tuple[ChapterModule, ...] = (
    CH02_MODULE,
    CH03_MODULE,
    CH04_MODULE,
    CH05_MODULE,
    CH07_MODULE,
    CH08_MODULE,
    CH09_MODULE,
    CH10_MODULE,
    CH11_MODULE,
    CH13_MODULE,
    CH16_MODULE,
    CH24_MODULE,
)


def register_modules(app: Flask) -> None:
    """Attach any blueprints defined by registered chapter modules."""
    for mod in REGISTERED_MODULES:
        if mod.blueprint is not None:
            if mod.url_prefix:
                app.register_blueprint(mod.blueprint, url_prefix=mod.url_prefix)
            else:
                app.register_blueprint(mod.blueprint)
