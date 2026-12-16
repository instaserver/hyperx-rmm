"""Windows remote desktop: the Automatic session choice and the capture's self-recovery.

The C# runs only on Windows. When a Mono C# compiler (mcs) is installed, the helper's session choice is compiled and
checked here too; otherwise those checks are skipped and the source checks still run.
"""
import re, shutil, subprocess, tempfile, unittest, pathlib
from helpers import ROOT

AGENT = ROOT / 'src/agent-release/windows-agent.ps1'


def desktop_source():
    return re.search(r"\$script:HxDesktopSource=@'\n(.*?)\n'@", AGENT.read_text(), re.S).group(1)


class Source(unittest.TestCase):
    def test_capture_recovers(self):
        s = desktop_source()
        # A capture that lost the screen rebuilds its buffers, then exits with ScreenLost; the helper restarts it.
        self.assertIn('ResetBuffers(); nextDesk = DateTime.MinValue;', s)
        self.assertIn('return AgentDesktop.ScreenLost;', s)
        self.assertIn('code == ScreenLost && c.Session == want', s)
        # Missing frame acknowledgements never freeze the picture.
        self.assertIn('acked = seq; full = true;', s)

    def test_automatic_session(self):
        s = desktop_source()
        self.assertIn('uint auto = AutoSession(rows, console, c == null ? 0 : c.Session);', s)
        self.assertIn('\\"auto\\":', s)
        self.assertIn('Automatic', (ROOT / 'src/remote/desktop.js').read_text())
        self.assertIn('<option value="0">Automatic</option>', (ROOT / 'src/remote/desktop.html').read_text())


HARNESS = r'''
using System; using System.Collections.Generic; using HyperX;
static class T {
    static AgentDesktop.SessionRow R(uint id, bool active, string user) {
        AgentDesktop.SessionRow r = new AgentDesktop.SessionRow(); r.Id = id; r.Active = active; r.User = user; r.Json = ""; return r;
    }
    static List<AgentDesktop.SessionRow> L(params AgentDesktop.SessionRow[] r) { return new List<AgentDesktop.SessionRow>(r); }
    static void Main() {
        Console.WriteLine(AgentDesktop.AutoSession(L(R(1, false, ""), R(2, true, "EXAMPLE\\admin")), 1, 0));
        Console.WriteLine(AgentDesktop.AutoSession(L(R(1, true, "EXAMPLE\\user"), R(2, true, "EXAMPLE\\admin")), 1, 2));
        Console.WriteLine(AgentDesktop.AutoSession(L(R(1, false, "")), 1, 0));
        Console.WriteLine(AgentDesktop.AutoSession(L(R(1, false, ""), R(2, true, "a"), R(3, true, "b")), 1, 3));
        Console.WriteLine(AgentDesktop.AutoSession(L(R(1, false, ""), R(3, true, "b"), R(2, true, "a")), 1, 0));
        Console.WriteLine(AgentDesktop.AutoSession(L(R(1, false, ""), R(2, false, "a")), 1, 2));
        Console.WriteLine(AgentDesktop.AutoSession(L(R(2, true, "a")), 0xFFFFFFFF, 0));
    }
}
'''


@unittest.skipUnless(shutil.which('mcs') and shutil.which('mono'), 'Mono C# compiler not installed')
class Compiled(unittest.TestCase):
    def test_auto_session_choice(self):
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            (d / 'desk.cs').write_text(desktop_source())
            (d / 't.cs').write_text(HARNESS)
            refs = ['-r:System.Drawing', '-r:System.Windows.Forms']
            subprocess.run(['mcs', '-target:library', *refs, '-out:' + str(d / 'desk.dll'), str(d / 'desk.cs')], check=True, capture_output=True)
            subprocess.run(['mcs', '-r:' + str(d / 'desk.dll'), *refs, '-out:' + str(d / 't.exe'), str(d / 't.cs')], check=True, capture_output=True)
            out = subprocess.run(['mono', str(d / 't.exe')], check=True, capture_output=True, text=True, cwd=d).stdout.split()
        self.assertEqual(out, [
            '2',    # console at the sign-in screen, someone on Remote Desktop: show their session
            '1',    # someone signed in at the console: the console wins
            '1',    # nobody signed in anywhere: the console
            '3',    # two Remote Desktop users: keep the one on screen
            '2',    # ... or start with the lowest session
            '1',    # a Remote Desktop session that is not active is ignored
            '2',    # console switching (no console session): the Remote Desktop session
        ])


if __name__ == '__main__':
    unittest.main()
