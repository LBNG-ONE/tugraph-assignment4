# -*- coding: utf-8 -*-
"""生成 lgraph_import 用的 import_config.json（Schema + CSV 文件映射）。"""
import io
import json
import os

WORK = r"D:\dsh\workplace\专业综合实践作业"
DATA = os.path.join(WORK, "作业4数据集", "processed")
OUT = os.path.join(WORK, "tugraph-assignment4", "pipeline", "import_config.json")


def v(label, props, primary="id"):
    return {"label": label, "type": "VERTEX",
            "properties": [{"name": n, "type": t, "optional": (n != primary)} for n, t in props],
            "primary": primary}


def e(label, src, dst, props=None):
    d = {"label": label, "type": "EDGE", "constraints": [[src, dst]]}
    if props:
        d["properties"] = [{"name": n, "type": t, "optional": True} for n, t in props]
    return d


schema = [
    v("Vulnerability", [
        ("id", "STRING"), ("description", "STRING"), ("published", "STRING"),
        ("last_modified", "STRING"), ("vuln_status", "STRING"),
        ("cvss_version", "STRING"), ("cvss_score", "DOUBLE"), ("cvss_severity", "STRING"),
        ("cvss_vector", "STRING"), ("attack_vector", "STRING"), ("attack_complexity", "STRING"),
        ("privileges_required", "STRING"), ("user_interaction", "STRING"),
        ("confidentiality_impact", "STRING"), ("integrity_impact", "STRING"),
        ("availability_impact", "STRING"), ("scope", "STRING"),
        ("n_products", "INT32"), ("n_weaknesses", "INT32"), ("n_references", "INT32"),
    ]),
    v("Vendor", [("id", "STRING"), ("name", "STRING")]),
    v("Product", [("id", "STRING"), ("name", "STRING"), ("vendor", "STRING")]),
    v("Weakness", [("id", "STRING"), ("name", "STRING"), ("abstraction", "STRING"),
                   ("description", "STRING")]),
    v("Reference", [("id", "STRING"), ("host", "STRING"), ("is_patch", "INT32")]),
    e("AFFECTS", "Vulnerability", "Product", [
        ("version", "STRING"), ("part", "STRING"), ("start_incl", "STRING"),
        ("start_excl", "STRING"), ("end_incl", "STRING"), ("end_excl", "STRING")]),
    e("HAS_WEAKNESS", "Vulnerability", "Weakness"),
    e("HAS_REFERENCE", "Vulnerability", "Reference", [("tags", "STRING")]),
    e("BELONGS_TO", "Product", "Vendor"),
    e("CHILD_OF", "Weakness", "Weakness"),
]


def fp(name):
    p = os.path.join(DATA, name).replace("\\", "/")
    if p.startswith("D:/"):
        p = "/mnt/d/" + p[3:]
    return p


def fv(csv_name, label, cols):
    return {"path": fp(csv_name), "header": 1, "format": "CSV", "label": label,
            "columns": cols}


def fe(csv_name, label, src, dst, cols):
    return {"path": fp(csv_name), "header": 1, "format": "CSV", "label": label,
            "SRC_ID": src, "DST_ID": dst, "columns": cols}


vcols = ["id", "description", "published", "last_modified", "vuln_status",
         "cvss_version", "cvss_score", "cvss_severity", "cvss_vector",
         "attack_vector", "attack_complexity", "privileges_required", "user_interaction",
         "confidentiality_impact", "integrity_impact", "availability_impact", "scope",
         "n_products", "n_weaknesses", "n_references"]

files = [
    fv("vulnerability.csv", "Vulnerability", vcols),
    fv("vendor.csv", "Vendor", ["id", "name"]),
    fv("product.csv", "Product", ["id", "name", "vendor"]),
    fv("weakness.csv", "Weakness", ["id", "name", "abstraction", "description"]),
    fv("reference.csv", "Reference", ["id", "host", "is_patch"]),
    fe("affects.csv", "AFFECTS", "Vulnerability", "Product",
       ["SRC_ID", "DST_ID", "version", "part", "start_incl", "start_excl", "end_incl", "end_excl"]),
    fe("has_weakness.csv", "HAS_WEAKNESS", "Vulnerability", "Weakness", ["SRC_ID", "DST_ID"]),
    fe("has_reference.csv", "HAS_REFERENCE", "Vulnerability", "Reference",
       ["SRC_ID", "DST_ID", "tags"]),
    fe("belongs_to.csv", "BELONGS_TO", "Product", "Vendor", ["SRC_ID", "DST_ID"]),
    fe("cwe_child_of.csv", "CHILD_OF", "Weakness", "Weakness", ["SRC_ID", "DST_ID"]),
]

cfg = {"schema": schema, "files": files}
with io.open(OUT, "w", encoding="utf-8") as f:
    json.dump(cfg, f, ensure_ascii=False, indent=2)
print("wrote", OUT, os.path.getsize(OUT), "bytes")
