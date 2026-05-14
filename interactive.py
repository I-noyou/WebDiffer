import json
import re
from datetime import datetime, timezone
from html.parser import HTMLParser
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.error import URLError, HTTPError
from urllib.parse import urlparse
from urllib.request import Request, urlopen


MAX_HTML_BYTES = 1_000_000
USER_AGENT = "WebDifferExtractor/1.0 (+https://localhost)"


class PageParser(HTMLParser):
	def __init__(self):
		super().__init__()
		self.title = ""
		self.meta_description = ""
		self.h1 = []
		self.h2 = []
		self.h3 = []
		self.links = []
		self._capture_title = False
		self._capture_heading = None
		self._buffer = []

	def handle_starttag(self, tag, attrs):
		attr_map = {k.lower(): v for k, v in attrs}

		if tag.lower() == "title":
			self._capture_title = True
			self._buffer = []

		if tag.lower() in {"h1", "h2", "h3"}:
			self._capture_heading = tag.lower()
			self._buffer = []

		if tag.lower() == "meta" and attr_map.get("name", "").lower() == "description":
			content = (attr_map.get("content") or "").strip()
			if content and not self.meta_description:
				self.meta_description = content

		if tag.lower() == "a":
			href = (attr_map.get("href") or "").strip()
			if href:
				self.links.append(href)

	def handle_endtag(self, tag):
		tag = tag.lower()
		text = " ".join(self._buffer).strip()

		if tag == "title" and self._capture_title:
			self.title = text
			self._capture_title = False
			self._buffer = []

		if self._capture_heading == tag:
			if text:
				if tag == "h1":
					self.h1.append(text)
				elif tag == "h2":
					self.h2.append(text)
				elif tag == "h3":
					self.h3.append(text)
			self._capture_heading = None
			self._buffer = []

	def handle_data(self, data):
		if self._capture_title or self._capture_heading:
			clean = data.strip()
			if clean:
				self._buffer.append(clean)


def is_valid_http_url(url):
	try:
		parsed = urlparse(url)
		return parsed.scheme in {"http", "https"} and bool(parsed.netloc)
	except Exception:
		return False


def clean_text_excerpt(html):
	without_scripts = re.sub(r"<script[\\s\\S]*?</script>", " ", html, flags=re.IGNORECASE)
	without_styles = re.sub(r"<style[\\s\\S]*?</style>", " ", without_scripts, flags=re.IGNORECASE)
	text = re.sub(r"<[^>]+>", " ", without_styles)
	text = re.sub(r"\\s+", " ", text).strip()
	return text[:600]


def infer_risk_signals(html, links):
	findings = []
	lower = html.lower()

	if "password" in lower and "http://" in lower:
		findings.append({
			"type": "Security",
			"severity": "High",
			"description": "Detected password-related content with non-HTTPS references.",
		})

	suspicious_terms = ["urgent", "limited time", "act now", "guaranteed", "crypto"]
	matched_terms = [term for term in suspicious_terms if term in lower]
	if matched_terms:
		findings.append({
			"type": "Content",
			"severity": "Medium",
			"description": f"Potential pressure language found: {', '.join(matched_terms[:3])}.",
		})

	external_links = [link for link in links if link.startswith("http://") or link.startswith("https://")]
	if len(external_links) > 30:
		findings.append({
			"type": "Behavioral",
			"severity": "Medium",
			"description": "Page contains a high number of external links.",
		})

	if "onerror=" in lower or "eval(" in lower:
		findings.append({
			"type": "Structural",
			"severity": "High",
			"description": "Potential script injection patterns detected in HTML source.",
		})

	if not findings:
		findings.append({
			"type": "Metadata",
			"severity": "Low",
			"description": "No high-confidence suspicious patterns detected by quick heuristics.",
		})

	return findings


def score_from_findings(findings):
	score = 0
	for finding in findings:
		sev = finding.get("severity", "Low").lower()
		if sev == "high":
			score += 30
		elif sev == "medium":
			score += 18
		else:
			score += 8
	return min(score, 100)


def extract_page_data(url):
	request = Request(url, headers={"User-Agent": USER_AGENT})
	with urlopen(request, timeout=20) as response:
		raw = response.read(MAX_HTML_BYTES)
		html = raw.decode("utf-8", errors="replace")

	parser = PageParser()
	parser.feed(html)

	findings = infer_risk_signals(html, parser.links)
	score = score_from_findings(findings)

	return {
		"url": url,
		"fetched_at": datetime.now(timezone.utc).isoformat(),
		"title": parser.title or "Untitled page",
		"meta_description": parser.meta_description,
		"headings": {
			"h1": parser.h1[:5],
			"h2": parser.h2[:8],
			"h3": parser.h3[:8],
		},
		"link_count": len(parser.links),
		"sample_links": parser.links[:10],
		"text_excerpt": clean_text_excerpt(html),
		"html_preview": html[:7000],
		"findings": findings,
		"risk_score": score,
	}


class ExtractHandler(BaseHTTPRequestHandler):
	def _send_json(self, payload, status=200):
		body = json.dumps(payload).encode("utf-8")
		self.send_response(status)
		self.send_header("Content-Type", "application/json")
		self.send_header("Content-Length", str(len(body)))
		self.send_header("Access-Control-Allow-Origin", "*")
		self.send_header("Access-Control-Allow-Headers", "Content-Type")
		self.send_header("Access-Control-Allow-Methods", "POST, OPTIONS")
		self.end_headers()
		self.wfile.write(body)

	def do_OPTIONS(self):
		self._send_json({"ok": True}, status=200)

	def do_POST(self):
		if self.path != "/extract":
			self._send_json({"error": "Not Found"}, status=404)
			return

		content_length = int(self.headers.get("Content-Length", "0"))
		raw_body = self.rfile.read(content_length) if content_length > 0 else b"{}"

		try:
			payload = json.loads(raw_body.decode("utf-8"))
		except json.JSONDecodeError:
			self._send_json({"error": "Invalid JSON body."}, status=400)
			return

		url = (payload.get("url") or "").strip()
		if not is_valid_http_url(url):
			self._send_json({"error": "Please provide a valid http/https URL."}, status=400)
			return

		try:
			result = extract_page_data(url)
			self._send_json(result, status=200)
		except HTTPError as exc:
			self._send_json({"error": f"Target returned HTTP {exc.code}."}, status=502)
		except URLError as exc:
			self._send_json({"error": f"Could not reach target URL: {exc.reason}."}, status=502)
		except Exception as exc:
			self._send_json({"error": f"Unexpected extraction error: {str(exc)}"}, status=500)


def run_server(host="127.0.0.1", port=8000):
	server = HTTPServer((host, port), ExtractHandler)
	print(f"[interactive.py] Backend running at http://{host}:{port}")
	server.serve_forever()


if __name__ == "__main__":
	run_server()
