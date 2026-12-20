# -*- coding: utf-8 -*-
"""作业4 · NVD CVE 2024 数据预处理 → 知识图谱 CSV。

输入（作业4数据集/raw/）:
  nvdcve-2.0-2024.json.gz   NVD CVE JSON Feed 2.0（2024 年）
  cwec_latest.xml.zip       MITRE CWE 目录（名称 + 父子层级）

输出（作业4数据集/processed/）:
  vulnerability.csv   39k+  CVE 节点
  vendor.csv          4.6k  Vendor 节点
  product.csv         18.7k Product 节点（vendor:product 唯一）
  weakness.csv        563   CWE 节点
  reference.csv       73k   Reference 节点（唯一 URL）
  affects.csv         CVE -> Product  (version/part)
  has_weakness.csv    CVE -> CWE
  has_reference.csv   CVE -> Reference (tags)
  belongs_to.csv      Product -> Vendor
  cwe_child_of.csv    CWE -> 父 CWE（CWE 层级）
  build_stats.json

说明：过滤 vulnStatus == Rejected 的 CVE（NVD 官方标记为"未使用/拒绝"）。
"""
import collections
import csv
import gzip
import io
import json
import os
import re
import sys
import zipfile
import xml.etree.ElementTree as ET

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

WORK = r"D:\dsh\workplace\专业综合实践作业"
RAW = os.path.join(WORK, "作业4数据集", "raw")
OUT = os.path.join(WORK, "作业4数据集", "processed")
os.makedirs(OUT, exist_ok=True)

NVD_GZ = os.path.join(RAW, "nvdcve-2.0-2024.json.gz")
CWE_ZIP = os.path.join(RAW, "cwec_latest.xml.zip")

NS = {"c": "http://cwe.mitre.org/cwe-8"}


def clean(s, n=1200):
    if s is None:
        return ""
    s = s.replace("\r", " ").replace("\n", " ").strip()
    return s[:n]


def load_cwe():
    """返回 (names: id->name, abstraction, desc, child_of: child_id -> [parent ids])."""
    z = zipfile.ZipFile(CWE_ZIP)
    name = z.namelist()[0]
    root = ET.fromstring(z.read(name))
    names, abstraction, desc, parents = {}, {}, {}, {}
    for w in root.findall(".//c:Weakness", NS):
        wid = "CWE-" + w.attrib.get("ID", "")
        names[wid] = w.attrib.get("Name", "")
        abstraction[wid] = w.attrib.get("Abstraction", "")
        d = w.find("c:Description", NS)
        desc[wid] = clean(d.text if d is not None else "", 400)
        ps = []
        for rel in w.findall(".//c:Related_Weakness", NS):
            if rel.attrib.get("Nature") == "ChildOf":
                ps.append("CWE-" + rel.attrib.get("CWE_ID", ""))
        parents[wid] = ps
    return names, abstraction, desc, parents


def pick_cvss(metrics):
    """挑一个主评分：v3.1 -> v3.0 -> v2。返回 dict。"""
    for key, ver in (("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0")):
        lst = metrics.get(key) or []
        if lst:
            primary = next((x for x in lst if x.get("type") == "Primary"), lst[0])
            d = primary.get("cvssData", {})
            return {
                "cvss_version": ver,
                "cvss_score": d.get("baseScore", ""),
                "cvss_severity": d.get("baseSeverity", ""),
                "cvss_vector": d.get("vectorString", ""),
                "attack_vector": d.get("attackVector", ""),
                "attack_complexity": d.get("attackComplexity", ""),
                "privileges_required": d.get("privilegesRequired", ""),
                "user_interaction": d.get("userInteraction", ""),
                "confidentiality_impact": d.get("confidentialityImpact", ""),
                "integrity_impact": d.get("integrityImpact", ""),
                "availability_impact": d.get("availabilityImpact", ""),
                "scope": d.get("scope", ""),
            }
    lst = metrics.get("cvssMetricV2") or []
    if lst:
        primary = next((x for x in lst if x.get("type") == "Primary"), lst[0])
        d = primary.get("cvssData", {})
        return {
            "cvss_version": "2.0",
            "cvss_score": d.get("baseScore", ""),
            "cvss_severity": primary.get("baseSeverity", d.get("baseSeverity", "")),
            "cvss_vector": d.get("vectorString", ""),
            "attack_vector": d.get("accessVector", ""),
            "attack_complexity": d.get("accessComplexity", ""),
            "privileges_required": "",
            "user_interaction": "",
            "confidentiality_impact": d.get("confidentialityImpact", ""),
            "integrity_impact": d.get("integrityImpact", ""),
            "availability_impact": d.get("availabilityImpact", ""),
            "scope": "",
        }
    return {k: "" for k in (
        "cvss_version", "cvss_score", "cvss_severity", "cvss_vector", "attack_vector",
        "attack_complexity", "privileges_required", "user_interaction",
        "confidentiality_impact", "integrity_impact", "availability_impact", "scope")}


def main():
    print("读取 NVD feed ...")
    with gzip.open(NVD_GZ, "rt", encoding="utf-8") as f:
        data = json.load(f)
    vulns = data["vulnerabilities"]
    print("  总记录:", len(vulns), " timestamp:", data.get("timestamp"))

    cwe_names, cwe_abs, cwe_desc, cwe_parents = load_cwe()
    print("  CWE 目录:", len(cwe_names), "个")

    v_rows = []
    p_rows, ven_rows, w_rows = {}, {}, {}
    ref_rows = {}
    e_affects, e_weak, e_ref, e_belongs, e_child = [], [], [], [], []

    seen_affects = set()
    seen_weak = set()
    seen_ref = set()
    rejected = 0

    for it in vulns:
        c = it["cve"]
        if c.get("vulnStatus") == "Rejected":
            rejected += 1
            continue
        cid = c["id"]

        # ---- description
        desc = ""
        for d in c.get("descriptions", []):
            if d.get("lang") == "en":
                desc = d.get("value", "")
                break
        if not desc:
            desc = (c.get("descriptions") or [{}])[0].get("value", "")

        # ---- CVSS
        cv = pick_cvss(c.get("metrics", {}))

        # ---- weaknesses
        wset = set()
        for w in c.get("weaknesses", []):
            for dd in w.get("description", []):
                val = (dd.get("value") or "").strip()
                if val.startswith("CWE-"):
                    wset.add(val)
        for wid in wset:
            if (cid, wid) not in seen_weak:
                seen_weak.add((cid, wid))
                e_weak.append((cid, wid))
            if wid not in w_rows:
                w_rows[wid] = {
                    "id": wid,
                    "name": cwe_names.get(wid, ""),
                    "abstraction": cwe_abs.get(wid, ""),
                    "description": cwe_desc.get(wid, ""),
                }

        # ---- CPE -> products
        prodset = set()
        for cfg in c.get("configurations", []):
            for node in cfg.get("nodes", []):
                for m in node.get("cpeMatch", []):
                    if not m.get("vulnerable", True):
                        continue
                    uri = m.get("criteria") or ""
                    parts = uri.split(":")
                    if len(parts) < 6:
                        continue
                    part, vendor, product, version = parts[2], parts[3], parts[4], parts[5]
                    if not vendor or not product:
                        continue
                    pid = "%s:%s" % (vendor, product)
                    prodset.add(pid)
                    key = (cid, pid, version, part)
                    if key not in seen_affects:
                        seen_affects.add(key)
                        e_affects.append((cid, pid, version, part,
                                          m.get("versionStartIncluding", ""),
                                          m.get("versionStartExcluding", ""),
                                          m.get("versionEndIncluding", ""),
                                          m.get("versionEndExcluding", "")))
                    if pid not in p_rows:
                        p_rows[pid] = {"id": pid, "name": product, "vendor": vendor}
                    if vendor not in ven_rows:
                        ven_rows[vendor] = {"id": vendor, "name": vendor}
        for pid in prodset:
            v, pr = pid.split(":", 1)
            if (pid, v) not in seen_ref:
                pass

        # ---- references
        rset = set()
        for r in c.get("references", []):
            url = (r.get("url") or "").strip()
            if not url:
                continue
            tags = ",".join(r.get("tags") or [])
            rset.add(url)
            if (cid, url) not in seen_ref:
                seen_ref.add((cid, url))
                e_ref.append((cid, url, tags))
            if url not in ref_rows:
                host = url.split("/")[2] if "://" in url and len(url.split("/")) > 2 else ""
                ref_rows[url] = {
                    "id": url,
                    "host": host,
                    "is_patch": 1 if "Patch" in (r.get("tags") or []) else 0,
                }
            elif "Patch" in (r.get("tags") or []):
                ref_rows[url]["is_patch"] = 1

        cv["cvss_score"] = float(cv["cvss_score"]) if cv["cvss_score"] not in ("", None) else 0.0

        v_rows.append({
            "id": cid,
            "description": clean(desc, 1500),
            "published": (c.get("published") or "")[:10],
            "last_modified": (c.get("lastModified") or "")[:10],
            "vuln_status": c.get("vulnStatus", ""),
            **cv,
            "n_products": len(prodset),
            "n_weaknesses": len(wset),
            "n_references": len(rset),
        })

    # ---- product -> vendor edges
    for pid, p in p_rows.items():
        v = p["vendor"]
        e_belongs.append((pid, v))

    # ---- CWE hierarchy edges（只保留图谱里出现的 CWE 之间的父子关系）
    have_cwe = set(w_rows.keys())
    _child_seen = set()
    for wid in w_rows:
        for par in cwe_parents.get(wid, []):
            if par in have_cwe and (wid, par) not in _child_seen:
                _child_seen.add((wid, par))
                e_child.append((wid, par))

    print("有效 CVE:", len(v_rows), " rejected:", rejected)
    print("vendors:", len(ven_rows), " products:", len(p_rows), " weaknesses:", len(w_rows),
          " references:", len(ref_rows))
    print("edges: affects=%d weak=%d ref=%d belongs=%d child=%d" % (
        len(e_affects), len(e_weak), len(e_ref), len(e_belongs), len(e_child)))

    # ---------------- 写 CSV ----------------
    def wcsv(name, header, rows):
        path = os.path.join(OUT, name)
        with io.open(path, "w", encoding="utf-8", newline="") as f:
            w = csv.writer(f)
            w.writerow(header)
            w.writerows(rows)
        print("  %-22s rows=%7d  %6.1f MB" % (name, len(rows), os.path.getsize(path) / 1e6))

    vcols = ["id", "description", "published", "last_modified", "vuln_status",
             "cvss_version", "cvss_score", "cvss_severity", "cvss_vector",
             "attack_vector", "attack_complexity", "privileges_required", "user_interaction",
             "confidentiality_impact", "integrity_impact", "availability_impact", "scope",
             "n_products", "n_weaknesses", "n_references"]
    wcsv("vulnerability.csv", vcols, [[r.get(c, "") for c in vcols] for r in v_rows])
    wcsv("vendor.csv", ["id", "name"], [[r["id"], r["name"]] for r in ven_rows.values()])
    wcsv("product.csv", ["id", "name", "vendor"], [[r["id"], r["name"], r["vendor"]] for r in p_rows.values()])
    wcols = ["id", "name", "abstraction", "description"]
    wcsv("weakness.csv", wcols, [[w_rows[w].get(c, "") for c in wcols] for w in w_rows])
    wcsv("reference.csv", ["id", "host", "is_patch"],
         [[r["id"], r["host"], r["is_patch"]] for r in ref_rows.values()])

    wcsv("affects.csv", ["SRC_ID", "DST_ID", "version", "part", "start_incl", "start_excl",
                         "end_incl", "end_excl"], e_affects)
    wcsv("has_weakness.csv", ["SRC_ID", "DST_ID"], e_weak)
    wcsv("has_reference.csv", ["SRC_ID", "DST_ID", "tags"], e_ref)
    wcsv("belongs_to.csv", ["SRC_ID", "DST_ID"], e_belongs)
    wcsv("cwe_child_of.csv", ["SRC_ID", "DST_ID"], e_child)

    # ---------------- 统计 ----------------
    sev = collections.Counter(r["cvss_severity"] for r in v_rows)
    av = collections.Counter(r["attack_vector"] for r in v_rows)
    y_vend = collections.Counter(r["vendor"] for r in p_rows.values())
    stats = {
        "nvd_timestamp": data.get("timestamp"),
        "total_raw": len(vulns), "rejected": rejected, "valid_cves": len(v_rows),
        "vendors": len(ven_rows), "products": len(p_rows), "weaknesses": len(w_rows),
        "references": len(ref_rows),
        "edges": {"AFFECTS": len(e_affects), "HAS_WEAKNESS": len(e_weak),
                  "HAS_REFERENCE": len(e_ref), "PRODUCT_BELONGS_TO_VENDOR": len(e_belongs),
                  "CWE_CHILD_OF": len(e_child)},
        "severity": dict(sev), "attack_vector": dict(av),
        "top_vendors": y_vend.most_common(15),
    }
    with io.open(os.path.join(OUT, "build_stats.json"), "w", encoding="utf-8") as f:
        json.dump(stats, f, ensure_ascii=False, indent=2)
    print("统计 -> build_stats.json")
    print(json.dumps({k: stats[k] for k in ("valid_cves", "vendors", "products", "weaknesses", "references")},
                     ensure_ascii=False))


if __name__ == "__main__":
    main()
