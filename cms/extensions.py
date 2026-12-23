from flask_cors import CORS
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_wtf import CSRFProtect

# Extension instances live here so both cms/__init__.py (init_app) and
# cms/routes.py (limiter decorators) can import them without a cycle.
cors = CORS()
csrf = CSRFProtect()
limiter = Limiter(key_func=get_remote_address, storage_uri="memory://")
