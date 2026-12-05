"""jailgap core: replay fail2ban's config load order and find jail settings
that silently do not apply (offline, stdlib only)."""
from __future__ import annotations

import difflib
import glob
import ipaddress
import os
import re

__all__ = ["load_config", "analyze", "parse_time", "Finding", "SEVERITY_ORDER"]

SEVERITY_ORDER = {"info": 0, "warn": 1, "error": 2}

KNOWN_KEYS = {
    "enabled", "mode", "filter", "logpath", "logencoding", "backend", "journalmatch",
    "action", "banaction", "banaction_allports", "port", "protocol", "chain",
    "maxretry", "maxmatches", "findtime", "bantime", "bantime.increment",
    "bantime.factor", "bantime.formula", "bantime.multipliers", "bantime.maxtime",
    "bantime.rndtime", "bantime.overalljails", "ignoreip", "ignoreself",
    "ignorecommand", "ignorecache", "usedns", "logtimezone", "datepattern",
    "prefregex", "failregex", "ignoreregex", "maxlines", "destemail", "sender",
    "sendername", "mta", "before", "after", "action_", "action_mw", "action_mwl",
    "action_xarf", "action_cf_mwl", "action_blocklist_de", "action_abuseipdb",
    "fail2ban_agent", "known", "polltime", "skip_if_nologs",
}
TIME_KEYS = ("bantime", "findtime", "bantime.maxtime", "bantime.rndtime")
SECURITY_KEYS = {"enabled", "filter", "logpath", "backend", "action", "banaction",
                 "maxretry", "findtime", "bantime", "ignoreip", "port"}
TRUE = {"1", "yes", "true", "on"}
FALSE = {"0", "no", "false", "off"}

_UNITS = [
    (r"y(?:ears?|y)?", 31536000), (r"mo(?:nths?)?", 2628000), (r"w(?:eeks?)?", 604800),
    (r"d(?:ays?|a)?", 86400), (r"h(?:ours?|h)?", 3600), (r"m(?:in(?:utes?)?|m)?", 60),
    (r"s(?:ec(?:onds?)?|s)?", 1),
]
_TIME_TOKEN = re.compile(
    r"\s*(\d+(?:\.\d+)?)\s*(" + "|".join(u for u, _ in _UNITS) + r")?(?![a-z])", re.I)


class Finding(dict):
    """A finding is a plain dict: rule, severity, jail, file, line, message."""


def parse_time(value):
    """Return seconds for a fail2ban time string, or None if unparseable.
    Supports plain seconds, -1 (permanent), and unit sums like '1h 30m'."""
    v = value.strip().lower()
    if re.fullmatch(r"-?\d+(?:\.\d+)?", v):
        return float(v)
    if not v:
        return None
    pos, total = 0, 0.0
    while pos < len(v):
        m = _TIME_TOKEN.match(v, pos)
        if not m or m.end() == pos:
            return None
        num, unit = float(m.group(1)), m.group(2) or "s"
        mult = next(mul for pat, mul in _UNITS if re.fullmatch(pat, unit, re.I))
        total += num * mult
        pos = m.end()
        while pos < len(v) and v[pos] in " +,":
            pos += 1
    return total


# ---------------------------------------------------------------- INI parsing

def parse_ini(path, text=None):
    """Parse a fail2ban-style INI file keeping line numbers.
    Returns (sections, duplicates): sections is a list of
    (section, key, value, line); duplicates lists (section, key, line, firstline)."""
    if text is None:
        with open(path, encoding="utf-8", errors="replace") as fh:
            text = fh.read()
    out, dups, seen = [], [], {}
    section, key, val_lines, kline = None, None, [], 0

    def flush():
        if section is not None and key is not None:
            out.append((section, key, "\n".join(val_lines).strip(), kline))

    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.rstrip("\r\n")
        stripped = line.strip()
        if not stripped or stripped[0] in "#;":
            continue
        if line[0] in " \t" and key is not None:
            val_lines.append(stripped)
            continue
        m = re.match(r"^\[([^\]]*)\]\s*(?:[#;].*)?$", stripped)
        if m:
            flush()
            section, key, val_lines = m.group(1), None, []
            continue
        m = re.match(r"^([^=:]+?)\s*[=:]\s?(.*)$", line)
        if m and section is not None:
            flush()
            key = m.group(1).strip().lower()
            val_lines = [m.group(2)]
            kline = n
            sk = (path, section, key)
            if sk in seen:
                dups.append((section, key, n, seen[sk]))
            else:
                seen[sk] = n
    flush()
    return out, dups


def _strip_inline(value):
    return re.split(r"\s+[#;]", value, 1)[0].strip()


# ---------------------------------------------------------------- loading

def load_order(confdir, base="jail"):
    """fail2ban order (jail.conf(5)): X.conf, X.d/*.conf, X.local, X.d/*.local."""
    files = []
    p = os.path.join(confdir, base + ".conf")
    if os.path.isfile(p):
        files.append(p)
    files += sorted(glob.glob(os.path.join(confdir, base + ".d", "*.conf")))
    p = os.path.join(confdir, base + ".local")
    if os.path.isfile(p):
        files.append(p)
    files += sorted(glob.glob(os.path.join(confdir, base + ".d", "*.local")))
    return files


class Config:
    def __init__(self, confdir):
        self.confdir = confdir
        self.files = []          # files in effective load order (includes expanded)
        self.assign = []         # (order, file, line, section, key, value)
        self.duplicates = []     # (file, section, key, line, firstline)
        self.missing_includes = []  # (file, line, target)
        self.defined_in_conf = set()  # sections that appear in any *.conf file

    # merged view: section -> key -> list of assignments (in order)
    def history(self, section, key):
        return [a for a in self.assign if a[3] == section and a[4] == key]

    def sections(self):
        seen = []
        for a in self.assign:
            if a[3] not in seen:
                seen.append(a[3])
        return seen

    def raw(self, section, key):
        h = self.history(section, key)
        if h:
            return h[-1]
        if section not in ("DEFAULT", "INCLUDES"):
            h = self.history("DEFAULT", key)
            if h:
                return h[-1]
        return None

    def get(self, section, key, default=None, interpolate=True):
        a = self.raw(section, key)
        if a is None:
            return default
        v = a[5]
        if key not in ("failregex", "ignoreregex", "prefregex", "datepattern",
                       "journalmatch", "action"):
            v = _strip_inline(v)
        return self.interp(section, v) if interpolate else v

    def interp(self, section, value, depth=0):
        if depth > 12:
            return value

        def rep(m):
            name = m.group(1).lower()
            if name == "__name__":
                return section
            if name.startswith("known/"):
                return m.group(0)
            a = self.raw(section, name)
            if a is None:
                return m.group(0)
            v = a[5]
            if name not in ("action",) and not name.startswith("action_"):
                v = _strip_inline(v)
            return self.interp(section, v, depth + 1)
        return re.sub(r"%\(([^)]+)\)s", rep, value)


def load_config(confdir):
    cfg = Config(confdir)
    order = [0]

    def read(path, chain=()):
        if path in chain:
            return
        try:
            entries, dups = parse_ini(path)
        except OSError:
            return
        inc = {"before": [], "after": []}
        for sec, key, val, line in entries:
            if sec == "INCLUDES" and key in inc:
                for t in val.split():
                    tp = t if os.path.isabs(t) else os.path.join(os.path.dirname(path), t)
                    if os.path.isfile(tp):
                        inc[key].append(tp)
                    else:
                        cfg.missing_includes.append((path, line, t))
        for tp in inc["before"]:
            read(tp, chain + (path,))
        # fail2ban also reads the .local sibling of an included file
        cfg.files.append(path)
        for sec, key, val, line in entries:
            if sec == "INCLUDES":
                continue
            order[0] += 1
            cfg.assign.append((order[0], path, line, sec, key, val))
            if path.endswith(".conf"):
                cfg.defined_in_conf.add(sec)
        for (sec, key, line, first) in dups:
            cfg.duplicates.append((path, sec, key, line, first))
        for tp in inc["after"]:
            read(tp, chain + (path,))
        if chain and path.endswith(".conf"):
            loc = path[:-5] + ".local"
            if os.path.isfile(loc):
                read(loc, chain + (path,))

    for f in load_order(confdir):
        read(f)
    return cfg


# ---------------------------------------------------------------- analysis

def _rel(cfg, path):
    try:
        return os.path.relpath(path, cfg.confdir)
    except ValueError:
        return path


def _bool(v):
    if v is None:
        return None
    s = v.strip().lower()
    if s in TRUE:
        return True
    if s in FALSE:
        return False
    return "bad"


def _split_actions(value):
    items, buf, depth = [], "", 0
    for ch in value:
        if ch == "[":
            depth += 1
        elif ch == "]":
            depth = max(0, depth - 1)
        if ch == "\n" and depth == 0:
            if buf.strip():
                items.append(buf.strip())
            buf = ""
        else:
            buf += ch
    if buf.strip():
        items.append(buf.strip())
    names = []
    for it in items:
        m = re.match(r"^([A-Za-z0-9_.\-/]+)", it)
        if m and "%(" not in it[:m.end() + 2]:
            names.append(m.group(1))
    return names


def _module_exists(cfg, kind, name):
    d = os.path.join(cfg.confdir, kind)
    return any(os.path.isfile(os.path.join(d, name + ext)) for ext in (".conf", ".local"))


def _ignoreip_risk(entry):
    """Return (severity, message) for one ignoreip token or None."""
    try:
        net = ipaddress.ip_network(entry, strict=False)
    except ValueError:
        if re.fullmatch(r"[A-Za-z0-9.\-]+", entry) and re.search(r"[A-Za-z]", entry):
            return ("info", f"'{entry}' is a hostname: fail2ban resolves it with DNS at "
                            "check time, so whoever controls that DNS record controls the allow list")
        return ("error", f"'{entry}' is not an IP, CIDR or hostname; fail2ban will reject it")
    if net.is_loopback or net.num_addresses == 1:
        return None
    v4 = net.version == 4
    if net.prefixlen == 0:
        return ("error", f"{net} ignores every address: this jail can never ban anyone")
    if (v4 and net.prefixlen <= 8) or (not v4 and net.prefixlen <= 16):
        if net.is_private:
            return ("warn", f"{net} exempts {net.num_addresses:,} internal addresses from banning; "
                            "one compromised internal host can brute-force freely")
        return ("error", f"{net} exempts {net.num_addresses:,} addresses from banning")
    if (v4 and net.prefixlen <= 16 and not net.is_private) or (not v4 and net.prefixlen <= 32):
        return ("warn", f"{net} exempts {net.num_addresses:,} public addresses from banning")
    return None


def _weaker(key, old, new):
    """True if the change from old to new weakens protection."""
    if key == "enabled":
        return _bool(old) is True and _bool(new) is False
    if key in ("bantime", "findtime"):
        o, n = parse_time(old), parse_time(new)
        if o is None or n is None:
            return False
        if key == "bantime":
            if o < 0:
                return n >= 0
            return 0 <= n < o
        return n < o
    if key == "maxretry":
        try:
            return int(new) > int(old)
        except ValueError:
            return False
    if key == "ignoreip":
        return len(new.split()) > len(old.split())
    return False


def analyze(cfg, root=None, jails=None):
    F = []

    def add(rule, sev, jail, a_or_path, line, msg):
        path = a_or_path
        F.append(Finding(rule=rule, severity=sev, jail=jail,
                         file=_rel(cfg, path) if path else None, line=line, message=msg))

    have_filters = os.path.isdir(os.path.join(cfg.confdir, "filter.d"))
    have_actions = os.path.isdir(os.path.join(cfg.confdir, "action.d"))

    for path, line, t in cfg.missing_includes:
        add("include-missing", "error", None, path, line,
            f"[INCLUDES] references '{t}' which does not exist; its variables stay undefined")
    for path, sec, key, line, first in cfg.duplicates:
        add("duplicate-key", "warn", sec, path, line,
            f"'{key}' set twice in [{sec}] of this file (first at line {first}); "
            "only one value survives and newer fail2ban versions refuse to start")

    sections = [s for s in cfg.sections() if s not in ("DEFAULT", "INCLUDES", "Definition", "Init")]
    conf_jails = [s for s in sections if s in cfg.defined_in_conf]

    # [DEFAULT] enabled = true in an override file turns on every jail
    for a in cfg.history("DEFAULT", "enabled"):
        if _bool(_strip_inline(a[5])) is True:
            n = sum(1 for s in sections if cfg.history(s, "enabled") == [])
            add("default-enabled", "warn", "DEFAULT", a[1], a[2],
                f"enabled = true in [DEFAULT] switches on every jail that does not set enabled "
                f"itself ({n} here), including ones whose log files or services do not exist")

    for sec in sections:
        if jails and sec not in jails:
            continue
        # option typos (any file)
        for a in [x for x in cfg.assign if x[3] == sec]:
            key = a[4]
            if key in KNOWN_KEYS or key.startswith("action_") or "%(" in a[5]:
                continue
            close = difflib.get_close_matches(key, sorted(KNOWN_KEYS), n=1, cutoff=0.75)
            if close:
                add("typo-option", "warn", sec, a[1], a[2],
                    f"unknown option '{key}' (did you mean '{close[0]}'?); fail2ban keeps it as a "
                    f"plain variable and the real '{close[0]}' stays at its inherited value")
        # section defined only in overrides that looks like a misspelled jail
        if sec not in cfg.defined_in_conf and conf_jails:
            close = difflib.get_close_matches(sec, conf_jails, n=1, cutoff=0.75)
            if close and not cfg.history(sec, "filter"):
                first = [x for x in cfg.assign if x[3] == sec][0]
                add("typo-jail", "warn", sec, first[1], first[2],
                    f"[{sec}] is not a jail defined in any .conf file (did you mean [{close[0]}]?); "
                    f"settings here do not reach [{close[0]}]")

        en_raw = cfg.raw(sec, "enabled")
        en = _bool(cfg.get(sec, "enabled", "false"))
        if en == "bad":
            add("bad-bool", "error", sec, en_raw[1], en_raw[2],
                f"enabled = '{cfg.get(sec, 'enabled')}' is not a boolean (use true/false)")
            en = False

        # later file flips a security setting
        for key in sorted(SECURITY_KEYS):
            h = cfg.history(sec, key)
            for prev, cur in zip(h, h[1:]):
                pv, cv = _strip_inline(prev[5]), _strip_inline(cur[5])
                if pv == cv or prev[1] == cur[1]:
                    continue
                weak = _weaker(key, pv, cv)
                sev = "warn" if weak else "info"
                if key == "enabled" and _bool(cv) is False:
                    rule = "disabled-by-later-file"
                else:
                    rule = "override-weakens" if weak else "override"
                add(rule, sev, sec, cur[1], cur[2],
                    f"{key} = '{cv}' overrides '{pv}' from {_rel(cfg, prev[1])}:{prev[2]} "
                    f"(later in fail2ban load order wins)")

        if not en:
            continue

        # time values
        for key in TIME_KEYS:
            a = cfg.raw(sec, key)
            if a is None:
                continue
            v = cfg.get(sec, key)
            if "%(" in v:
                continue
            if parse_time(v) is None:
                add("bad-time", "error", sec, a[1], a[2],
                    f"{key} = '{v}' is not a fail2ban time (e.g. 600, 10m, 1h 30m, -1)")
        bt, ft = parse_time(cfg.get(sec, "bantime", "600")), parse_time(cfg.get(sec, "findtime", "600"))
        mt_raw = cfg.raw(sec, "bantime.maxtime")
        if (_bool(cfg.get(sec, "bantime.increment", "false")) is True and mt_raw
                and bt is not None and bt > 0):
            mt = parse_time(cfg.get(sec, "bantime.maxtime"))
            if mt is not None and 0 < mt < bt:
                add("increment-capped", "warn", sec, mt_raw[1], mt_raw[2],
                    f"bantime.maxtime ({mt:g}s) is below bantime ({bt:g}s): incremental bans "
                    "are capped shorter than the first ban")
        if ft is not None and ft == 0:
            a = cfg.raw(sec, "findtime")
            add("zero-findtime", "error", sec, a[1], a[2],
                "findtime is 0: failures never accumulate, so the jail cannot trigger")
        a = cfg.raw(sec, "maxretry")
        if a is not None:
            mr = cfg.get(sec, "maxretry")
            try:
                if int(mr) < 1:
                    add("bad-maxretry", "error", sec, a[1], a[2], f"maxretry = {mr} must be >= 1")
            except ValueError:
                add("bad-maxretry", "error", sec, a[1], a[2], f"maxretry = '{mr}' is not an integer")

        # filter
        filt_raw = cfg.get(sec, "filter")
        filt = (filt_raw if filt_raw is not None else sec).strip()
        fname = re.split(r"[\[\s]", filt, 1)[0] if filt else ""
        if "%(" in filt:
            fa = cfg.raw(sec, "filter")
            add("unresolved", "warn", sec, fa[1], fa[2], f"filter '{filt}' has an undefined variable")
        elif have_filters and fname and not _module_exists(cfg, "filter.d", fname):
            fa = cfg.raw(sec, "filter") or (cfg.history(sec, "enabled") or
                                            [x for x in cfg.assign if x[3] == sec])[-1]
            how = "set explicitly" if filt_raw is not None else "defaults to the jail name"
            add("filter-missing", "error", sec, fa[1], fa[2],
                f"filter '{fname}' ({how}) has no filter.d/{fname}.conf; the jail fails to start")

        # actions
        act = cfg.get(sec, "action")
        if act is not None and have_actions:
            aa = cfg.raw(sec, "action")
            for name in _split_actions(act):
                if not _module_exists(cfg, "action.d", name):
                    add("action-missing", "error", sec, aa[1], aa[2],
                        f"action '{name}' has no action.d/{name}.conf; nothing gets banned")
            if "%(" in re.sub(r"%\(known/[^)]*\)s", "", act):
                left = sorted(set(re.findall(r"%\(([^)]+)\)s", act)) - {"known"})
                left = [x for x in left if not x.startswith("known/")]
                if left:
                    add("unresolved", "warn", sec, aa[1], aa[2],
                        f"action uses undefined variable(s) {', '.join(left)}")

        # backend / logpath
        backend = (cfg.get(sec, "backend", "auto") or "auto").strip().lower()
        own_lp = [x for x in cfg.history(sec, "logpath")]
        if backend.startswith("systemd"):
            if own_lp:
                add("logpath-ignored", "warn", sec, own_lp[-1][1], own_lp[-1][2],
                    "backend is systemd, so logpath is ignored; matching relies on journalmatch")
        else:
            lp = cfg.get(sec, "logpath")
            if lp is None:
                a = (cfg.history(sec, "enabled") or [x for x in cfg.assign if x[3] == sec])[-1]
                add("logpath-unset", "error", sec, a[1], a[2],
                    f"backend '{backend}' needs a logpath but none is set")
            elif "%(" in lp:
                a = cfg.raw(sec, "logpath")
                add("unresolved", "warn", sec, a[1], a[2], f"logpath '{lp}' has an undefined variable")
            elif root is not None:
                a = cfg.raw(sec, "logpath")
                pats = [p for p in re.split(r"\s+", lp) if p and p.lower() not in ("tail", "head")]
                found = False
                for p in pats:
                    rp = os.path.join(root, p.lstrip("/"))
                    if glob.glob(rp):
                        found = True
                if not found:
                    add("logpath-missing", "error", sec, a[1], a[2],
                        f"no file matches logpath '{lp}' under {root}; fail2ban refuses to "
                        "start this jail")

        # ignoreip
        ip = cfg.get(sec, "ignoreip")
        if ip:
            a = cfg.raw(sec, "ignoreip")
            for tok in re.split(r"[\s,]+", ip):
                if not tok or "%(" in tok:
                    continue
                r = _ignoreip_risk(tok)
                if r:
                    add("broad-ignoreip" if r[0] != "info" else "dns-ignoreip",
                        r[0], sec, a[1], a[2], r[1])
    # inherited settings (e.g. [DEFAULT] ignoreip) produce one finding per jail; merge them
    merged = {}
    for f in F:
        k = (f["rule"], f["severity"], f["file"], f["line"], f["message"])
        if k in merged:
            if f["jail"] and f["jail"] not in merged[k]["jails"]:
                merged[k]["jails"].append(f["jail"])
        else:
            f["jails"] = [f["jail"]] if f["jail"] else []
            merged[k] = f
    F = list(merged.values())
    for f in F:
        f["jail"] = ", ".join(f["jails"]) if f["jails"] else None
    F.sort(key=lambda f: (-SEVERITY_ORDER[f["severity"]], f["jail"] or "", f["file"] or "", f["line"] or 0))
    return F


def effective(cfg, sec):
    keys = ["enabled", "filter", "backend", "logpath", "action", "banaction", "port",
            "maxretry", "findtime", "bantime", "ignoreip"]
    out = {}
    for k in keys:
        a = cfg.raw(sec, k)
        if a is None:
            continue
        out[k] = {"value": cfg.get(sec, k), "from": f"{_rel(cfg, a[1])}:{a[2]}",
                  "section": a[3]}
    return out


def enabled_jails(cfg):
    secs = [s for s in cfg.sections() if s not in ("DEFAULT", "INCLUDES", "Definition", "Init")]
    return [s for s in secs if _bool(cfg.get(s, "enabled", "false")) is True]
