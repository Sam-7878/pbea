"""Raw corpus I/O: JSONL files may be stored gzip-compressed (*.jsonl.gz)
to keep large corpora within repository limits. Content is unchanged."""
import gzip
import json
import pathlib


def resolve(p):
    p = pathlib.Path(p)
    if p.exists():
        return p
    gz = p.with_name(p.name + ".gz")
    return gz if gz.exists() else p


def exists(p):
    return resolve(p).exists()


def lines(p):
    p = resolve(p)
    with (gzip.open(p, "rt") if p.suffix == ".gz" else p.open()) as f:
        for line in f:
            if line.strip():
                yield json.loads(line)


def meta_path(p):
    """drift.jsonl or drift.jsonl.gz -> drift.meta.json"""
    p = pathlib.Path(p)
    return p.with_name(p.name.split(".")[0] + ".meta.json")
