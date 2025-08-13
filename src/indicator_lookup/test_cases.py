from __future__ import annotations

from typing import Dict, List


# Each test case contains a realistic mix of 5–10 indicators across types.
# Values are benign/public examples or dummy hashes that satisfy format rules.
TEST_CASES: Dict[str, List[str]] = {
	"all_types_small": [
		"d41d8cd98f00b204e9800998ecf8427e",  # MD5 (empty string)
		"da39a3ee5e6b4b0d3255bfef95601890afd80709",  # SHA1 (empty string)
		"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",  # SHA256 (empty)
		"https://example.com",
		"example.net",
		"8.8.8.8",
	],
	"web_mixed": [
		"https://example.com/path?x=1",
		"http://test.example.org/sub/route",
		"www.example.org/index.html",
		"example.co.uk",
		"1.1.1.1",
		"8.8.4.4",
		"2001:4860:4860::8888",
	],
	"hash_heavy": [
		"d41d8cd98f00b204e9800998ecf8427e",
		"4a7d1ed414474e4033ac29ccb8653d9b",  # MD5
		"da39a3ee5e6b4b0d3255bfef95601890afd80709",
		"1f40fc92da241694750979ee6cf582f2d5d7d28e18335de05abc54d0560e0f53",  # SHA256
		"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		"https://iana.org",
	],
	"network_mixed": [
		"17.253.144.10",  # Apple ASN sample IP
		"93.184.216.34",  # example.com A
		"2606:2800:220:1:248:1893:25c8:1946",  # example.com AAAA
		"example.com",
		"https://www.iana.org/domains/reserved",
		"www.example.net/dir/page",
	],
	"urls_with_paths": [
		"https://example.com/a/b/c?query=1",
		"http://example.org/#fragment",
		"www.sub.example.com/deep/path/file.txt",
		"https://iana.org/time-zones",
		"example.org",
		"8.8.8.8",
	],
	"suspicious_lookalikes": [
		"paypa1.com",
		"micros0ft-support.com",
		"g00gle.secure-login.net",
		"hxxp://example.com",  # malformed, expected to be skipped by classifier
		"login-verification.example",
		"support-update.example.com",
	],
	"random_hashes": [
		"0123456789abcdef0123456789abcdef",  # MD5-like
		"abcdefabcdefabcdefabcdefabcdefabcdefabcd",  # SHA1-like
		"abcdef" * 10 + "abcd",  # 64 hex chars (SHA256-like)
		"example.com",
		"https://example.com",
	],
}


