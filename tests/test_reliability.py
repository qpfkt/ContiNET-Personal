"""Isolated tests. Never contact external services or use system configuration."""
import io
import json
from pathlib import Path
import signal
import tarfile
import tempfile
import unittest
from unittest.mock import Mock, patch

from src import vpn


class Reliability(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        paths = {key: str(self.base / Path(getattr(vpn, key)).name) for key in (
            "S_PATH", "N_PATH", "SUBS_PATH", "SB_CONF", "USAGE_PATH", "FIRST_PW", "LOCK",
            "CERT", "KEY", "CADDYFILE", "WEB", "SB", "GUARD_STATUS")}
        overrides = patch.multiple(vpn, D=tmp.name, **paths)
        overrides.start()
        self.addCleanup(overrides.stop)
        self.mock(vpn.os, "geteuid", return_value=1000)
        self.run = self.mock(vpn, "run", return_value=(0, "{}", ""))
        self.service = self.mock(vpn, "svc", return_value=True)
        self.reload = self.mock(vpn, "reload_singbox", return_value="ok")
        self.mock(vpn, "singbox_pids", return_value=[1])
        Path(vpn.WEB).mkdir()
        for path in (vpn.SB, vpn.CERT, vpn.KEY, vpn.CADDYFILE, vpn.SB_CONF, vpn.FIRST_PW):
            Path(path).write_text("old")
        settings = dict(sni="example.org", hy2_sni="example.org", ip="192.0.2.1", priv="private",
                        pub="public", sid="00", api_secret="dummy", panel_hash="hash", subdomain="example.org")
        nodes = [dict(name="Server", direct=True, auto=False)]
        self.st = vpn.State(settings, nodes, [vpn.default_sub(settings, nodes)])
        self.st.save()

    def mock(self, obj, name, **kwargs):
        p = patch.object(obj, name, **kwargs)
        self.addCleanup(p.stop)
        return p.start()

    def test_aggregate_gap_is_not_charged(self):
        g = vpn.Guard()
        g.totals = (10, 20)
        g.count(dict(uploadTotal=100, downloadTotal=200), {"all": [1, 2]})
        g.count(dict(uploadTotal=110, downloadTotal=250), {})
        self.assertEqual(g.pending, {"all": [1, 2]})
        self.assertEqual(g.unattributed, [99, 228])

    def test_manual_reset_between_tick_and_flush(self):
        g = vpn.Guard()
        g.reload()
        g.over = {}
        g.pending["all"] = [99, 88]
        g.conns["c"] = [100, 200, 0, "all"]
        self.st.reset_usage("all")
        g.flush()
        rec = vpn.load_usage()["subs"]["all"]
        self.assertEqual((rec["up"], rec["down"]), (0, 0))
        self.assertIsNone(g.conns["c"][0])
        g.pending["all"] = [1, 2]
        g.flush()
        self.assertEqual(vpn.load_usage()["subs"]["all"]["up"], 1)

    def test_month_boundary_discards_old_pending(self):
        g = vpn.Guard()
        g.epochs = {"all": ("2000-01-01", None)}
        g.pending = {"all": [1, 2]}
        g.reload()
        self.assertFalse(g.pending)

    def test_write_failure_preserves_pending(self):
        g = vpn.Guard()
        g.reload()
        g.pending = {"all": [3, 4]}
        self.mock(vpn, "save_json", side_effect=OSError("write failed"))
        with self.assertRaises(OSError):
            g.flush()
        self.assertEqual(g.pending, {"all": [3, 4]})

    def test_sigterm_flush(self):
        guard = Mock(pending={"all": [3, 4]})
        callbacks = {}
        self.mock(vpn, "Guard", return_value=guard)
        self.mock(vpn.threading, "Thread")
        self.mock(vpn.signal, "signal", side_effect=callbacks.__setitem__)
        guard.tick.side_effect = lambda now: callbacks[signal.SIGTERM](None, None) or {}
        guard.health.snapshot.return_value = {}
        vpn.cmd_guard()
        guard.flush.assert_called_once_with()

    def test_panel_only_accepts_ids_and_legacy_collision_prefers_id(self):
        self.st.subs.insert(0, {"name": "all", "id": "123456"})
        self.assertEqual(self.st.sub("all")["id"], "all")
        self.assertEqual(self.st.sub("All countries")["id"], "all")
        with self.assertRaises(vpn.Fail):
            vpn.Panel.change(self.st, "DELETE", ["subs", "All countries"], {})
        with self.assertRaises(vpn.Fail):
            self.st.add_sub("123456")
        with self.assertRaises(vpn.Fail):
            self.st.edit_sub("all", {"name": "123456"})

    def test_backup_omits_plaintext_and_ignores_legacy_copy(self):
        path = self.base / "backup.tgz"
        with tarfile.open(fileobj=io.BytesIO(vpn.make_backup()), mode="r:gz") as src:
            self.assertNotIn(".panel-first-password", src.getnames())
            with tarfile.open(path, "w:gz") as dst:
                for member in src:
                    dst.addfile(member, src.extractfile(member))
                member = tarfile.TarInfo(".panel-first-password")
                member.size = 3
                dst.addfile(member, io.BytesIO(b"old"))
        files, s = vpn.read_backup(path)
        self.assertNotIn(".panel-first-password", files)
        self.assertEqual(s["panel_hash"], "hash")

    def test_reload_failure_rolls_back_config_links_and_usage(self):
        old = self.contents()
        link = Path(vpn.WEB, self.st.subs[0]["token"])
        original = link.stat()
        self.reload.side_effect = [vpn.Fail("reload failed"), "ok"]
        self.st.subs[0]["token"] = "f" * 32
        with self.assertRaisesRegex(vpn.Fail, "reload failed"):
            self.st.commit(usage={"subs": {}})
        self.assertEqual(self.contents(), old)
        self.assertEqual(self.reload.call_count, 2)
        restored = link.stat()
        self.assertEqual((restored.st_mode, restored.st_uid, restored.st_gid),
                         (original.st_mode, original.st_uid, original.st_gid))

    def contents(self):
        return {f: f.read_bytes() for f in self.base.rglob("*") if f.is_file() and f.name != ".lock"}

    def archive(self):
        path = self.base / "backup.tgz"
        path.write_bytes(vpn.make_backup())
        self.st.s["panel_hash"] = "new"
        self.st.save()
        return path

    def test_restore_preflight_failure_leaves_live_files_alone(self):
        path = self.archive()
        old = self.contents()
        self.run.side_effect = lambda args: (1, "", "bad") if args[0] == vpn.SB else (0, "{}", "")
        with self.assertRaisesRegex(vpn.Fail, "sing-box"):
            vpn.cmd_restore(path, yes=True)
        self.assertEqual(self.contents(), old)
        self.service.assert_not_called()

    def test_clean_setup_creates_default_link(self):
        for path in (vpn.S_PATH, vpn.SUBS_PATH, vpn.N_PATH):
            Path(path).unlink()
        self.mock(vpn.os, "chown")
        self.mock(vpn, "ids", return_value=(0, 0))
        def run(args):
            if "reality-keypair" in args:
                return 0, "PrivateKey: dummy\nPublicKey: dummy", ""
            if "rand" in args:
                return 0, "00", ""
            return 0, "{}", ""
        self.run.side_effect = run
        with patch.dict(vpn.os.environ, {"PUBLIC_IP": "192.0.2.1", "SERVER_NAME": "Test"}, clear=True):
            vpn.cmd_init()
        self.assertEqual(vpn.State().sub("all")["nodes"], ["Test"])

    def test_successful_restore_removes_stale_password(self):
        path = self.archive()
        self.mock(vpn.time, "sleep")
        def service(action, name):
            if name == vpn.SVC_GUARD and action in ("stop", "restart"):
                # On this fresh fixture, the file first appears when the lock is taken.
                self.assertFalse(Path(vpn.LOCK).exists())
            return True
        self.service.side_effect = service
        mkstemp = tempfile.mkstemp
        with tempfile.TemporaryDirectory() as root:
            def temp(**kwargs):
                if kwargs.get("dir") == "/root":
                    kwargs["dir"] = root
                return mkstemp(**kwargs)
            self.mock(vpn.tempfile, "mkstemp", side_effect=temp)
            vpn.cmd_restore(path, yes=True)
        self.assertEqual(vpn.State().s["panel_hash"], "hash")
        self.assertFalse(Path(vpn.FIRST_PW).exists())
        self.reload.assert_called_once_with(restart=True)

    def test_restore_restart_failure_rolls_back(self):
        path = self.archive()
        old = self.contents()
        self.mock(vpn, "restart_restored_services", side_effect=[vpn.Fail("restart failed"), None])
        mkstemp = tempfile.mkstemp
        with tempfile.TemporaryDirectory() as root:
            def temp(**kwargs):
                if kwargs.get("dir") == "/root":
                    kwargs["dir"] = root
                return mkstemp(**kwargs)
            self.mock(vpn.tempfile, "mkstemp", side_effect=temp)
            with self.assertRaisesRegex(vpn.Fail, "restart failed"):
                vpn.cmd_restore(path, yes=True)
        self.assertEqual(self.contents(), old)
        self.assertEqual(vpn.restart_restored_services.call_count, 2)


if __name__ == "__main__":
    unittest.main()
