# Vittorio Enzo Lester - Final Project (Incident Response CTF)
import urllib.request
import json
import re
import csv
import io
import base64
import hashlib
from datetime import datetime

# Instructor's public evidence repository (Raw URL)
REPO_BASE_URL = "https://raw.githubusercontent.com/profdan-dc/final-project/refs/heads/main/itsc-1342-cc/"
regex_patterns = {
	"ssh-keys": [
		r"ssh-dss (AAAAB3NzaC1kc3[0-9A-Za-z+/]+[=]{0,3})",
		r"ecdsa-sha2-nistp256 (AAAAE2VjZHNhLXNoYTItbmlzdHAyNT[0-9A-Za-z+/]+[=]{0,3})",
		r"ecdsa-sha2-nistp384 (AAAAE2VjZHNhLXNoYTItbmlzdHAzOD[0-9A-Za-z+/]+[=]{0,3})",
		r"ecdsa-sha2-nistp521 (AAAAE2VjZHNhLXNoYTItbmlzdHA1Mj[0-9A-Za-z+/]+[=]{0,3})",
		r"ssh-ed25519 (AAAAC3NzaC1lZDI1NTE5[0-9A-Za-z+/]+[=]{0,3})",
		r"ssh-rsa (AAAAB3NzaC1yc2[0-9A-Za-z+/]+[=]{0,3})",
	],
	"ssh-user": [
		r"ssh-dss AAAAB3NzaC1kc3[0-9A-Za-z+/]+[=]{0,3}(\s.*)?",
		r"ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNT[0-9A-Za-z+/]+[=]{0,3}(\s.*)?",
		r"ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzOD[0-9A-Za-z+/]+[=]{0,3}(\s.*)?",
		r"ecdsa-sha2-nistp521 AAAAE2VjZHNhLXNoYTItbmlzdHA1Mj[0-9A-Za-z+/]+[=]{0,3}(\s.*)?",
		r"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5[0-9A-Za-z+/]+[=]{0,3}(\s.*)?",
		r"ssh-rsa AAAAB3NzaC1yc2[0-9A-Za-z+/]+[=]{0,3}(\s.*)?"
	],
	"ssh-full": [
		r"ssh-dss (AAAAB3NzaC1kc3[0-9A-Za-z+/]+[=]{0,3}\s.*)?",
		r"ecdsa-sha2-nistp256 (AAAAE2VjZHNhLXNoYTItbmlzdHAyNT[0-9A-Za-z+/]+[=]{0,3}\s.*)?",
		r"ecdsa-sha2-nistp384 (AAAAE2VjZHNhLXNoYTItbmlzdHAzOD[0-9A-Za-z+/]+[=]{0,3}\s.*)?",
		r"ecdsa-sha2-nistp521 (AAAAE2VjZHNhLXNoYTItbmlzdHA1Mj[0-9A-Za-z+/]+[=]{0,3}\s.*)?",
		r"ssh-ed25519 (AAAAC3NzaC1lZDI1NTE5[0-9A-Za-z+/]+[=]{0,3}\s.*)?",
		r"ssh-rsa (AAAAB3NzaC1yc2[0-9A-Za-z+/]+[=]{0,3}\s.*)?"
	],
	"payload_id": [r"payload_id=(\w{1,})"]
}

class IncidentInvestigator:
	def __init__(self, repo_base_url, analyst_badge_id):
		self.repo_base_url = repo_base_url.rstrip("/") + "/"
		self.analyst_badge_id = str(analyst_badge_id).strip()

	def fetch_file(self, filename):
		"""Helper method: downloads and returns the raw text of a file from the evidence repo."""
		url = self.repo_base_url + filename
		with urllib.request.urlopen(url) as response:
			return response.read().decode("utf-8")

	def stage1_find_user(self):
		"""
		70% Milestone:
		1. Fetch 'network_capture.json' using self.fetch_file() and parse it as JSON.
		2. Use RegEx to locate all leaked SSH keys (ssh-rsa ...).
		3. Filter for the key belonging to the '@sec-ops.local' domain.
		4. Return ONLY the username portion (before the '@').
		"""
		# TODO: Implement Stage 1
		global regex_patterns
		data = self.fetch_file("network_capture..json")
		users = []
		keys = []
		for pattern in regex_patterns["ssh-full"]:
			output = re.findall(pattern, data)
			for key in output:
				if (key not in keys) and ("@sec-ops.local" in key):
					keys.append(key)
		if len(keys) == 0:
			return None
		for key in keys:
			user = key.split("@sec-ops.local")[0].split(" ")[1]
			users.append(user)
		return users[0]

	def stage2_decode_event(self, username):
		"""
		80% Milestone:
		1. Fetch 'user_sessions.csv' using self.fetch_file() and parse it with csv.DictReader(io.StringIO(...)).
		2. Collect all rows belonging to `username` into a list.
		3. Use datetime.strptime() to find the MOST RECENT session for that user.
		4. Base64-decode that session's encoded token and return the decoded Event ID string.
		"""
		data_raw = self.fetch_file("user_sessions.csv")
		data = csv.DictReader(io.StringIO(data_raw))
		sessions = {}
		newest = ""
		for row in data:
			if row["acct_handle"] == username:
				sessions[row["login_ts"]] = row["b64_blob"]
				if row["login_ts"] > newest:
					newest = row["login_ts"]
		token = base64.b64decode(sessions[newest])
		return token.decode("utf-8")

	def stage3_parse_log(self, event_id):
		"""
		90% Milestone:
		1. Fetch 'auth_server.log' using self.fetch_file().
		2. Find the log line containing `event_id`.
		3. Extract the payload_id value (e.g., EXFIL_KEY_...) from that line.
		4. Extract the log's timestamp and reformat it to 'YYYY-MM-DD' using datetime.
		5. Return a tuple: (secret_key, clean_date)
		"""
		# TODO: Implement Stage 3
		global regex_patterns
		data = self.fetch_file("auth_server.log")
		target_logs = []
		payload_ids = {}
		for line in data.split("\n"):
			if event_id in line:
				target_logs.append(line)
		for log in target_logs:
			for pattern in regex_patterns["payload_id"]:
				output = re.findall(pattern, log)
				for id in output:
					date = log.split("[")[1]
					date = date.split("]")[0]
					date = datetime.strptime(date, "%b %d %Y %H:%M:%S").strftime("%Y-%m-%d")
					payload_ids[id] = date
		first_key = next(iter(payload_ids))
		output = (first_key, payload_ids[first_key])
		return output

	def stage4_generate_flag(self, username, event_id, secret_key, clean_date):
		"""
		100% Milestone:
		1. Combine the evidence into a single pipe-delimited string:
		   f"{username}|{event_id}|{secret_key}|{clean_date}|{self.analyst_badge_id}"
		2. Return the lowercase SHA-256 hex digest of that string.
		"""
		# TODO: Implement Stage 4
		final_string = f"{username}|{event_id}|{secret_key}|{clean_date}|{self.analyst_badge_id}"
		final_hash = hashlib.sha256(final_string.encode("utf-8")).hexdigest()
		print(f"Final Hash: {final_hash}")
		return final_hash


if __name__ == "__main__":
	# Chain of Custody: Replace "000000" with your college CWID before generating your final report!
	my_badge_id = "100685153"

	inv = IncidentInvestigator(REPO_BASE_URL, my_badge_id)
	user = inv.stage1_find_user()
	evt = inv.stage2_decode_event(user)
	secret, date_str = inv.stage3_parse_log(evt)
	final_flag = inv.stage4_generate_flag(user, evt, secret, date_str)

	print(f"Analyst Badge ID : {my_badge_id}")
	print(f"Compromised User : {user}")
	print(f"Event Reference  : {evt}")
	print(f"Exfiltrated Key  : {secret} (Date: {date_str})")
	print(f"FINAL SHA256 FLAG: {final_flag}")
