import http.server, json
class Hook(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["content-length"])))
        incident = body["incident"]
        print("ALERT", incident["level"], incident["source"], flush=True)
        print(body["text"], flush=True)
        self.send_response(200)
        self.end_headers()
    def log_message(self, *_): pass
http.server.HTTPServer(("", 8080), Hook).serve_forever()
