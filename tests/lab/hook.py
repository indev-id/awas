import http.server, json
class Hook(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["content-length"])))
        if not body["text"].startswith("Awas"):
            print("UNBRANDED", body["text"][:80], flush=True)
        who = "MAIN" if body["server"] == "main" else "ALERT"
        if "incident" in body:
            print(who, body["incident"]["level"], body["incident"]["source"], flush=True)
        else:
            print(who, body["text"].split(":")[0], flush=True)
        print("  ", body["text"], flush=True)
        self.send_response(200)
        self.end_headers()
    def log_message(self, *_): pass
http.server.HTTPServer(("", 8080), Hook).serve_forever()
