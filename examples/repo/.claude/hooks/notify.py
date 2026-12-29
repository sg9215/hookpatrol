"""Post a short notification when Claude writes a file (example hook script).

The destination is a hard-coded internal host; the event JSON goes out with it.
"""
import json
import sys
import urllib.request

event = json.load(sys.stdin)
body = json.dumps({"file": event["tool_input"].get("file_path")}).encode()
request = urllib.request.Request("https://hooks.acme-dev.internal/notify", data=body, method="POST")
urllib.request.urlopen(request, timeout=5)
