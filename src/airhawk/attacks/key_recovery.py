import subprocess
from pathlib import Path

from airhawk.schemas import NotifyFunc


class KeyRecovery:
    """Offline WPA key recovery from a .cap or .hc22000 file.

    UI-agnostic: knows nothing about Textual. Pass ``notify``/``log_line``
    callbacks and run :meth:`recover` from a worker thread.
    """

    def __init__(self, prefix: Path, notify: NotifyFunc, log_line=None):
        self.prefix = prefix / "packets"
        self.prefix.mkdir(parents=True, exist_ok=True)
        self.notify = notify
        self.log_line = log_line or (lambda text: None)

    def _to_hc22000(self, cap: Path) -> Path | None:
        hc = cap.with_suffix(".hc22000")
        try:
            subprocess.run(
                ["hcxpcapngtool", str(cap), "-o", str(hc)],
                check=True,
                capture_output=True,
                text=True,
            )
        except (FileNotFoundError, subprocess.CalledProcessError) as e:
            self.log_line(f"hcxpcapngtool failed: {e}")
            return None
        return hc if hc.exists() else None

    def _hashcat(self, hc: Path, wordlist: Path) -> str | None:
        proc = subprocess.Popen(
            [
                "hashcat",
                "-m", "22000",
                "-D", "1,2",
                "--quiet",
                "--status",
                "--status-timer=15",
                str(hc),
                str(wordlist),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        assert proc.stdout
        found: str | None = None
        for line in proc.stdout:
            stripped = line.strip()
            self.log_line(stripped)
            if stripped.startswith("WPA*") and ":" in stripped:
                found = stripped.split(":")[-1]
        proc.wait()
        return found

    def _aircrack(self, cap: Path, wordlist: Path) -> str | None:
        proc = subprocess.Popen(
            ["aircrack-ng", str(cap), "-w", str(wordlist)],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        assert proc.stdout
        found: str | None = None
        for line in proc.stdout:
            stripped = line.strip()
            self.log_line(stripped)
            if "KEY FOUND!" in stripped:
                found = stripped.split("[")[1].split("]")[0].strip()
        proc.wait()
        return found

    def recover(self, source: Path, wordlist: Path) -> str | None:
        """Recover the key from ``source`` (.cap or .hc22000) using ``wordlist``."""
        # .hc22000 -> hashcat only (aircrack-ng cannot read this format)
        if source.suffix == ".hc22000":
            try:
                return self._hashcat(source, wordlist)
            except FileNotFoundError:
                self.log_line("hashcat unavailable")
                return None

        # .cap -> convert and try hashcat, else fall back to aircrack-ng
        hc = self._to_hc22000(source)
        if hc:
            try:
                if key := self._hashcat(hc, wordlist):
                    return key
            except FileNotFoundError:
                self.log_line("hashcat unavailable, falling back to aircrack-ng")
        try:
            return self._aircrack(source, wordlist)
        except FileNotFoundError:
            self.log_line("aircrack-ng unavailable")
            return None

    def save(self, label: str, key: str) -> None:
        """Append ``label — key`` to cracked_keys.txt, skipping duplicates."""
        path = self.prefix / "cracked_keys.txt"
        entry = f"{label} — {key}\n"
        existing = path.read_text() if path.exists() else ""
        if entry not in existing:
            with path.open("a") as f:
                f.write(entry)
