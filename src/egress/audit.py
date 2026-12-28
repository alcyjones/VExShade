"""Log de auditoria append-only em JSONL com cadeia de hashes (tamper-evident).

Cada entrada nova recebe:
  * ``seq``       — número sequencial (1, 2, 3, ...);
  * ``prev_hash`` — hash SHA-256 da entrada anterior (GENESIS_HASH na primeira);
  * ``hash``      — SHA-256 do JSON canônico da entrada (sem o campo ``hash``).

Qualquer alteração/remoção de uma linha quebra a cadeia e é detectada por ``verify()``.
Entradas antigas sem ``seq``/``hash`` (formato legado) são aceitas como prefixo antes do
início da cadeia; a cadeia começa na primeira entrada gravada por esta versão.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import threading
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

try:  # lock entre processos (múltiplas réplicas do broker compartilham o audit.jsonl)
    import fcntl
except ImportError:  # pragma: no cover - plataformas sem fcntl
    fcntl = None  # type: ignore[assignment]

GENESIS_HASH = "0" * 64


def _canonical(entry: dict[str, Any]) -> str:
    return json.dumps(entry, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def entry_hash(entry: dict[str, Any]) -> str:
    """SHA-256 do JSON canônico da entrada, excluindo o próprio campo ``hash``."""
    body = {k: v for k, v in entry.items() if k != "hash"}
    return hashlib.sha256(_canonical(body).encode("utf-8")).hexdigest()


class AuditLog:
    def __init__(self, path: str | Path, memory: int = 2000) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._memory: deque[dict[str, Any]] = deque(maxlen=memory)
        self._seq = 0
        self._last_hash = GENESIS_HASH
        self._sig: tuple[int, int] | None = None
        self._load_tail()
        self._init_chain()

    # ------------------------------------------------------------------ load
    def _disk_sig(self) -> tuple[int, int] | None:
        try:
            st = self.path.stat()
            return (st.st_mtime_ns, st.st_size)
        except OSError:
            return None

    def _load_tail(self) -> None:
        try:
            st = self.path.stat()
        except OSError:
            self._sig = None
            return
        try:
            with self.path.open("r", encoding="utf-8") as fh:
                for line in deque(fh, maxlen=self._memory.maxlen or 2000):
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        entry = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if isinstance(entry, dict):
                        self._memory.append(entry)
        except OSError:
            pass
        self._sig = (st.st_mtime_ns, st.st_size)

    def _refresh_tail_locked(self) -> None:
        """Recarrega a memória se outra réplica/processo gravou no arquivo desde a última leitura."""
        sig = self._disk_sig()
        if sig == self._sig:
            return
        if sig is None:
            self._memory.clear()
            self._sig = None
            return
        try:
            with self.path.open("r", encoding="utf-8") as fh:
                lines = deque(fh, maxlen=self._memory.maxlen or 2000)
            fresh: deque[dict[str, Any]] = deque(maxlen=self._memory.maxlen or 2000)
            for line in lines:
                line = line.strip()
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(entry, dict):
                    fresh.append(entry)
            self._memory = fresh
            self._sig = sig
        except OSError:
            pass

    @staticmethod
    def _last_line_from_fh(fh: Any) -> str | None:
        """Lê apenas o final de um arquivo binário aberto para descobrir a última linha não vazia."""
        try:
            fh.seek(0, 2)
            size = fh.tell()
            if size == 0:
                return None
            pos = size
            data = b""
            while pos > 0 and data.count(b"\n") < 2:
                step = min(8192, pos)
                pos -= step
                fh.seek(pos)
                data = fh.read(step) + data
            lines = [ln for ln in data.decode("utf-8", errors="replace").splitlines() if ln.strip()]
            return lines[-1] if lines else None
        except OSError:
            return None

    def _last_line(self) -> str | None:
        """Lê apenas o final do arquivo para descobrir a última entrada (eficiente)."""
        try:
            with self.path.open("rb") as fh:
                return self._last_line_from_fh(fh)
        except OSError:
            return None

    def _init_chain(self) -> None:
        last = self._last_line()
        if not last:
            return
        try:
            entry = json.loads(last)
        except json.JSONDecodeError:
            return
        if (
            isinstance(entry, dict)
            and isinstance(entry.get("seq"), int)
            and isinstance(entry.get("hash"), str)
        ):
            # continua a cadeia existente
            self._seq = entry["seq"]
            self._last_hash = entry["hash"]
        else:
            # arquivo legado (sem cadeia): a nova cadeia começa na próxima entrada
            self._seq = 0
            self._last_hash = GENESIS_HASH

    # ----------------------------------------------------------------- write
    def write(self, event: str, **fields: Any) -> dict[str, Any]:
        with self._lock:
            # trava o arquivo entre processos: várias réplicas do broker podem compartilhar o mesmo audit.jsonl
            with self.path.open("a+b") as fh:
                if fcntl is not None:
                    fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
                try:
                    fh.flush()
                    last = self._last_line_from_fh(fh)
                    seq, last_hash = self._seq, self._last_hash
                    if last:
                        try:
                            prev = json.loads(last)
                        except json.JSONDecodeError:
                            prev = None
                        if (
                            isinstance(prev, dict)
                            and isinstance(prev.get("seq"), int)
                            and isinstance(prev.get("hash"), str)
                        ):
                            seq, last_hash = prev["seq"], prev["hash"]
                        else:
                            # arquivo legado (sem cadeia): nova cadeia começa aqui
                            seq, last_hash = 0, GENESIS_HASH
                    entry: dict[str, Any] = {
                        "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
                        "event": event,
                    }
                    entry.update({k: v for k, v in fields.items() if v is not None})
                    entry["seq"] = seq + 1
                    entry["prev_hash"] = last_hash
                    entry["hash"] = entry_hash(entry)
                    line = json.dumps(entry, ensure_ascii=False, default=str)
                    fh.seek(0, 2)
                    fh.write((line + "\n").encode("utf-8"))
                    fh.flush()
                    self._seq = entry["seq"]
                    self._last_hash = entry["hash"]
                finally:
                    if fcntl is not None:
                        try:
                            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
                        except OSError:
                            pass
            # a memória local pode estar defasada em relação ao arquivo (outra réplica gravou);
            # força o tail() a recarregar do disco na próxima leitura (custo O(1) na escrita)
            self._sig = None
            self._memory.append(entry)
            return entry

    @contextlib.contextmanager
    def snapshot(self):
        """Congela o arquivo para leitura consistente (ex.: gerar relatório + bundle do mesmo instante).

        Adquire o lock local (RLock) e um flock exclusivo no arquivo, bloqueando escritas de outras
        réplicas enquanto o bloco roda. Use em operações curtas (geração de relatório/bundle).
        """
        with self._lock:
            fh = None
            try:
                with contextlib.suppress(OSError):
                    self.path.parent.mkdir(parents=True, exist_ok=True)
                fh = self.path.open("a+b")
                if fcntl is not None:
                    fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
                self._refresh_tail_locked()
                yield
            finally:
                if fh is not None:
                    if fcntl is not None:
                        with contextlib.suppress(OSError):
                            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
                    with contextlib.suppress(OSError):
                        fh.close()

    # ------------------------------------------------------------------ read
    def tail(
        self,
        limit: int = 100,
        event: str | None = None,
        session: str | None = None,
        client: str | None = None,
    ) -> list[dict[str, Any]]:
        """Últimas entradas (mais novas primeiro), com filtro opcional por evento/sessão/cliente.

        ``event`` e ``client`` aceitam um nome ou lista separada por vírgula.
        """
        cap = self._memory.maxlen or 2000
        limit = max(1, min(int(limit), cap))
        events = {e.strip() for e in event.split(",") if e.strip()} if event else None
        clients = {c.strip() for c in client.split(",") if c.strip()} if client else None
        with self._lock:
            self._refresh_tail_locked()
            items = list(self._memory)
        out: list[dict[str, Any]] = []
        for entry in reversed(items):
            if events and entry.get("event") not in events:
                continue
            if session and entry.get("session") != session:
                continue
            if clients and (entry.get("client") or "unknown") not in clients:
                continue
            out.append(entry)
            if len(out) >= limit:
                break
        return out

    def export_text(self) -> str:
        try:
            return self.path.read_text(encoding="utf-8")
        except OSError:
            return ""

    def verify(self) -> dict[str, Any]:
        """Recalcula a cadeia de hashes do arquivo e aponta a primeira divergência."""
        result: dict[str, Any] = {
            "ok": True,
            "entries": 0,
            "hashed": 0,
            "legacy": 0,
            "last_seq": 0,
            "last_hash": GENESIS_HASH,
            "last_ts": None,
            "error": None,
        }
        if not self.path.exists():
            return result
        chain_started = False
        prev_hash = GENESIS_HASH
        expected_seq = 1
        try:
            with self.path.open("r", encoding="utf-8") as fh:
                for lineno, raw in enumerate(fh, start=1):
                    line = raw.strip()
                    if not line:
                        continue
                    result["entries"] += 1
                    try:
                        entry = json.loads(line)
                    except json.JSONDecodeError:
                        return {**result, "ok": False, "error": f"linha {lineno}: JSON inválido"}
                    if not isinstance(entry, dict):
                        return {**result, "ok": False, "error": f"linha {lineno}: entrada não é um objeto"}
                    if "hash" not in entry:
                        if chain_started:
                            return {
                                **result,
                                "ok": False,
                                "error": f"linha {lineno}: entrada sem hash após o início da cadeia",
                            }
                        result["legacy"] += 1
                        continue
                    chain_started = True
                    if entry.get("seq") != expected_seq:
                        return {
                            **result,
                            "ok": False,
                            "error": f"linha {lineno}: seq {entry.get('seq')!r} != esperado {expected_seq}",
                        }
                    if entry.get("prev_hash") != prev_hash:
                        return {
                            **result,
                            "ok": False,
                            "error": f"linha {lineno}: prev_hash não encadeia com a entrada anterior",
                        }
                    if entry_hash(entry) != entry.get("hash"):
                        return {
                            **result,
                            "ok": False,
                            "error": f"linha {lineno}: hash não confere (conteúdo alterado)",
                        }
                    prev_hash = entry["hash"]
                    result["hashed"] += 1
                    result["last_seq"] = entry["seq"]
                    result["last_hash"] = entry["hash"]
                    result["last_ts"] = entry.get("ts")
                    expected_seq += 1
        except OSError as exc:
            return {**result, "ok": False, "error": f"erro ao ler auditoria: {exc}"}
        return result

    @property
    def memory_limit(self) -> int:
        return self._memory.maxlen or 2000
