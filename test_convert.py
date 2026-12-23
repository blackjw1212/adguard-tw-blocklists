import unittest
from convert import convert


class ConvertTest(unittest.TestCase):
    def rules(self, text, exact=()):
        return convert(text, set(exact))[0]

    def test_plain_domain_covers_subdomains(self):
        self.assertEqual(self.rules("Bad.com  #!165scams"), ["||bad.com^"])

    def test_shared_suffix_is_exact_only(self):
        self.assertEqual(self.rules("myshopify.com", ["myshopify.com"]), ["|myshopify.com^"])

    def test_tld_wildcard(self):
        self.assertEqual(self.rules("abc.blogspot.*"), ["||abc.blogspot.*^"])

    def test_unsafe_or_useless_entries_are_skipped(self):
        self.assertEqual(self.rules("# c\n/^https?://x/\n51j*.com\ngoogleplay\n34.102.218.71\n"), [])


if __name__ == "__main__":
    unittest.main()
