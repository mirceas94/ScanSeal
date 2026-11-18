"""A failed ZAP API call must not put the api key (it is in the request URL) into the error text shown in the UI."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from unittest import mock

from tools.zap_tool import ZAPClient

resp = mock.Mock(status_code=500)
with mock.patch("tools.zap_tool.requests.get", return_value=resp):
    try:
        ZAPClient("http://127.0.0.1:8080", "SECRETKEY")._get("core/action/newSession/", overwrite="true")
        raise SystemExit("no error raised")
    except RuntimeError as e:
        assert "SECRETKEY" not in str(e) and "HTTP 500" in str(e), str(e)
print("ok")
