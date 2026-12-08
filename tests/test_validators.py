import unittest
from ioc_cleaner import (
    get_ip_version,
    is_valid_hash,
    is_valid_domain,
    is_valid_url
)


class TestIOCValidators(unittest.TestCase):
    def test_get_ip_version(self):
        # Valid IPv4
        self.assertEqual(get_ip_version("192.168.1.1"), 4)
        self.assertEqual(get_ip_version("0.0.0.0"), 4)
        self.assertEqual(get_ip_version("255.255.255.255"), 4)

        # Valid IPv6
        self.assertEqual(
            get_ip_version("2001:0db8:85a3:0000:0000:8a2e:0370:7334"), 6
        )
        self.assertEqual(get_ip_version("::1"), 6)
        self.assertEqual(get_ip_version("2001:db8::1"), 6)

        # Invalid IPs
        self.assertIsNone(get_ip_version("256.1.1.1"))
        self.assertIsNone(get_ip_version("192.168.1"))
        self.assertIsNone(get_ip_version("192.168.1.1.1"))
        self.assertIsNone(get_ip_version("abcd"))
        self.assertIsNone(get_ip_version(""))
        self.assertIsNone(get_ip_version(None))


    def test_is_valid_hash(self):
        # Valid MD5
        self.assertTrue(
            is_valid_hash("d41d8cd98f00b204e9800998ecf8427e", "md5")
        )

        # Valid SHA1
        self.assertTrue(
            is_valid_hash(
                "da39a3ee5e6b4b0d3255bfef95601890afd80709",
                "sha1"
            )
        )

        # Valid SHA256
        self.assertTrue(
            is_valid_hash(
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                "sha256"
            )
        )

        # Uppercase hashes
        self.assertTrue(
            is_valid_hash(
                "D41D8CD98F00B204E9800998ECF8427E",
                "md5"
            )
        )

        # Invalid lengths
        self.assertFalse(is_valid_hash("abc123", "md5"))
        self.assertFalse(is_valid_hash("d41d8cd98f00b204e9800998ecf842", "md5"))
        self.assertFalse(is_valid_hash("a" * 31, "md5"))
        self.assertFalse(is_valid_hash("a" * 39, "sha1"))
        self.assertFalse(is_valid_hash("a" * 63, "sha256"))

        # Invalid characters
        self.assertFalse(
            is_valid_hash("g41d8cd98f00b204e9800998ecf8427e", "md5")
        )

        # Empty / None
        self.assertFalse(is_valid_hash("", "md5"))
        self.assertFalse(is_valid_hash(None, "md5"))

        # Unsupported algorithm
        self.assertFalse(
            is_valid_hash(
                "d41d8cd98f00b204e9800998ecf8427e",
                "sha512"
            )
        )


    def test_is_valid_domain(self):
        # Valid domains
        self.assertTrue(is_valid_domain("example.com"))
        self.assertTrue(is_valid_domain("sub.example.co.uk"))
        self.assertTrue(is_valid_domain("my-site.com"))
        self.assertTrue(is_valid_domain("a.io"))

        # Invalid domains
        self.assertFalse(is_valid_domain("invalid_domain"))
        self.assertFalse(is_valid_domain("example..com"))
        self.assertFalse(is_valid_domain(".example.com"))
        self.assertFalse(is_valid_domain("example.com."))
        self.assertFalse(is_valid_domain("-example.com"))
        self.assertFalse(is_valid_domain("example-.com"))
        self.assertFalse(is_valid_domain("example"))
        self.assertFalse(is_valid_domain(""))

        # None
        self.assertFalse(is_valid_domain(None))


    def test_is_valid_url(self):
        # Valid URLs
        self.assertTrue(is_valid_url("http://example.com"))
        self.assertTrue(is_valid_url("https://example.com"))
        self.assertTrue(
            is_valid_url(
                "https://sub.example.co.uk/path?query=param"
            )
        )
        self.assertTrue(
            is_valid_url(
                "https://example.com/path/to/page#section"
            )
        )

        # Valid IP URLs (supported)
        self.assertTrue(is_valid_url("http://127.0.0.1"))

        # Invalid localhost URLs (not supported)
        self.assertFalse(is_valid_url("http://localhost"))

        # Invalid URLs
        self.assertFalse(is_valid_url("invalid_url"))
        self.assertFalse(is_valid_url("http:///example.com"))
        self.assertFalse(is_valid_url("://example.com"))
        self.assertFalse(is_valid_url("http://"))
        self.assertFalse(is_valid_url("example.com"))
        self.assertFalse(is_valid_url(""))

        # Unsupported or malformed schemes
        self.assertFalse(is_valid_url("ftp://example.com"))
        self.assertFalse(is_valid_url("javascript:alert(1)"))

        # Invalid port formats
        self.assertFalse(
            is_valid_url("https://example.com:abc/path")
        )
        self.assertFalse(
            is_valid_url("https://example.com:0/path")
        )
        self.assertFalse(
            is_valid_url("https://example.com:/path")
        )

        # Embedded credentials should not be allowed
        self.assertFalse(
            is_valid_url("https://user:pass@example.com")
        )

        # Whitespace in URL
        self.assertFalse(
            is_valid_url("https://example.com/login page")
        )

        # IPv6 literal host
        self.assertTrue(
            is_valid_url("http://[2001:db8::1]/status")
        )

        # Maximum valid port
        self.assertTrue(
            is_valid_url("https://example.com:65535/path")
        )

        # Port out of range
        self.assertFalse(
            is_valid_url("https://example.com:65536/path")
        )

        # Negative port
        self.assertFalse(
            is_valid_url("https://example.com:-80/path")
        )

        # IPv6 HTTPS
        self.assertTrue(
            is_valid_url("https://[2001:db8::1]/")
        )

        # IPv6 with port
        self.assertTrue(
            is_valid_url("https://[2001:db8::1]:443/path")
        )

        # Malformed IPv6 literal
        self.assertFalse(
            is_valid_url("http://[2001:::db8]/")
        )
        
        # None
        self.assertFalse(is_valid_url(None))