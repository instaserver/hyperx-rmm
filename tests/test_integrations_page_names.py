"""The Integrations page loads every integrations-*.js as a classic script in one global scope and every wizard
lives in one HTML file, so a top-level name or an element id used twice breaks a card (the second script throws
"Identifier has already been declared" and never runs)."""
import collections
import pathlib
import re
import unittest

CMD = pathlib.Path(__file__).resolve().parent.parent / 'src' / 'command'
DECL = re.compile(r'^(?:async\s+)?(?:function\s*\*?\s*([A-Za-z_$][\w$]*)|(?:const|let|var|class)\s+([A-Za-z_$][\w$]*))', re.M)


class IntegrationsPageNames(unittest.TestCase):
    def test_element_ids_are_unique(self):
        html = (CMD / 'integrations.html').read_text()
        dup = {k: n for k, n in collections.Counter(re.findall(r'\bid="([^"]+)"', html)).items() if n > 1}
        self.assertEqual(dup, {})

    def test_top_level_names_are_unique_across_scripts(self):
        html = (CMD / 'integrations.html').read_text()
        seen, dup = {}, []
        for src in re.findall(r'<script[^>]*src="(integrations[^"?]*\.js)', html):
            text = (CMD / src).read_text()
            for m in DECL.finditer(text):
                for name in re.split(r'\s*,\s*', m.group(1) or m.group(2)):
                    if name in seen and seen[name] != src:
                        dup.append((name, seen[name], src))
                    seen.setdefault(name, src)
        self.assertEqual(dup, [])

    def test_wizard_scripts_only_use_ids_that_exist(self):
        html = (CMD / 'integrations.html').read_text()
        ids = set(re.findall(r'\bid="([^"]+)"', html))
        for src in ('integrations-m365.js', 'integrations-storage.js'):
            used = set(re.findall(r"\$\('([^']+)'\)", (CMD / src).read_text()))
            self.assertEqual(sorted(used - ids), [], src)


if __name__ == '__main__':
    unittest.main()
