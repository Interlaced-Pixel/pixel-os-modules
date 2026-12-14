#!/usr/bin/env node
"use strict";
const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");
const { execFileSync } = require("node:child_process");

const ROOT = path.resolve(__dirname, "..");
const PACKAGES_DIR = path.join(ROOT, "packages");
const PREBUILT_DIR = path.join(ROOT, "prebuilt");
const ID_RE = /^[a-z0-9_-]{1,24}$/;

const args = process.argv.slice(2);
let buildPrebuilt = false;
let only = null;
let cross = process.env.CROSS || null;
let sdkDir = path.join(ROOT, "modules", "sdk");

for (let i = 0; i < args.length; i++) {
  if (args[i] === "--build-prebuilt") buildPrebuilt = true;
  else if (args[i] === "--only") only = args[++i];
  else if (args[i] === "--cross") cross = args[++i];
  else if (args[i] === "--sdk-dir") sdkDir = args[++i];
}

function findCross() {
  if (cross) return cross;
  for (const cand of ["aarch64-elf-", "aarch64-none-elf-", "aarch64-linux-gnu-"]) {
    try {
      execFileSync("which", [cand + "gcc"], { stdio: "ignore" });
      return cand;
    } catch {}
  }
  throw new Error("No AArch64 cross-compiler found");
}

function buildPxelf3(meta, pkgDir, srcPath, cfgText) {
  const prefix = findCross();
  const sources = [srcPath];
  for (const rel of meta.sources || []) sources.push(path.join(pkgDir, rel));
  const includeDirs = (meta.include_dirs || []).map((r) => path.join(pkgDir, r));
  const tmp = fs.mkdtempSync("/tmp/pxelf3-");
  try {
    const objs = [];
    for (let i = 0; i < sources.length; i++) {
      const s = sources[i];
      const isCpp = /\.(cpp|cc|cxx)$/i.test(s);
      const compiler = prefix + (isCpp ? "g++" : "gcc");
      const obj = path.join(tmp, `${String(i).padStart(3, "0")}.o`);
      const flags = [
        "-c", s, "-o", obj,
        "-I", sdkDir, "-I", path.join(sdkDir, "include"),
        ...includeDirs.flatMap((d) => ["-I", d]),
        ...(meta.defines || []),
        "-ffreestanding", "-nostdlib", "-O2", "-Wall", "-Wextra",
        "-fvisibility=hidden", "-fno-pic", "-fno-pie", "-mno-outline-atomics", "-mcmodel=large", "-fcommon",
        ...(isCpp ? ["-std=c++17", "-fno-exceptions", "-fno-rtti", "-fno-threadsafe-statics"] : ["-std=gnu11"]),
      ];
      execFileSync(compiler, flags, { stdio: "inherit" });
      objs.push(obj);
    }
    const elfPath = path.join(tmp, "mod.elf");
    execFileSync(prefix + "ld", ["-r", "-o", elfPath, ...objs], { stdio: "inherit" });
    const elfBytes = fs.readFileSync(elfPath);
    const parts = [
      Buffer.from(meta.version, "utf8"),
      Buffer.from(meta.category || "system", "utf8"),
      Buffer.from(meta.description || "", "utf8"),
      Buffer.from((meta.depends || []).join(","), "utf8"),
      Buffer.from(path.basename(srcPath), "utf8"),
      fs.readFileSync(srcPath),
      Buffer.from(cfgText ? cfgText + "\n" : "", "utf8"),
    ];
    const hdr = Buffer.alloc(40);
    Buffer.from("PXELF3\0\0", "ascii").copy(hdr, 0);
    for (let i = 0; i < parts.length; i++) hdr.writeUInt32LE(parts[i].length, 8 + i * 4);
    hdr.writeUInt32LE(elfBytes.length, 36);
    return Buffer.concat([hdr, ...parts, elfBytes]);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

const packages = [];
const seen = new Set();
for (const name of fs.readdirSync(PACKAGES_DIR).sort()) {
  const pkgDir = path.join(PACKAGES_DIR, name);
  if (!fs.statSync(pkgDir).isDirectory()) continue;
  const manifestPath = path.join(pkgDir, "manifest.json");
  if (!fs.existsSync(manifestPath)) throw new Error(`${name} missing manifest.json`);
  const meta = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
  const pid = meta.id;
  if (!ID_RE.test(pid) || pid !== name) throw new Error(`Invalid package id ${pid}`);
  const srcPath = path.join(pkgDir, meta.src || "");
  if (!meta.src || !fs.existsSync(srcPath)) throw new Error(`${pid} missing src ${meta.src}`);
  const srcBytes = fs.readFileSync(srcPath);
  if (!srcBytes.includes("pixel_module_init") || !srcBytes.includes("pixel_module_describe")) {
    throw new Error(`${pid} missing required ABI entrypoints`);
  }
  const cfgPath = path.join(pkgDir, "config.conf");
  const cfg = fs.existsSync(cfgPath) ? fs.readFileSync(cfgPath, "utf8").trim() : "";
  const pbPath = path.join(PREBUILT_DIR, `${pid}.pxelf3`);
  if (buildPrebuilt && (!only || only === pid)) {
    fs.mkdirSync(PREBUILT_DIR, { recursive: true });
    fs.writeFileSync(pbPath, buildPxelf3(meta, pkgDir, srcPath, cfg));
  }
  const pbBytes = fs.readFileSync(pbPath);
  if (pbBytes.length <= 40 || !pbBytes.subarray(0, 8).equals(Buffer.from("PXELF3\0\0"))) {
    throw new Error(`${pid} invalid PXELF3 bundle`);
  }
  seen.add(pid);
  const entry = {
    id: pid,
    version: meta.version,
    category: meta.category || "system",
    description: meta.description || "",
    depends: meta.depends || [],
    src: meta.src,
    src_bytes: srcBytes.length,
    default_config: cfg,
    sha256: crypto.createHash("sha256").update(srcBytes).digest("hex"),
    prebuilt: `prebuilt/${pid}.pxelf3`,
    prebuilt_bytes: pbBytes.length,
    prebuilt_sha256: crypto.createHash("sha256").update(pbBytes).digest("hex"),
    portable_dir: `/opt/modules/${pid}`,
  };
  const pxusrPath = path.join(PREBUILT_DIR, `${pid}.pxusr`);
  if (fs.existsSync(pxusrPath)) {
    const pxusrBytes = fs.readFileSync(pxusrPath);
    entry.pxusr = `prebuilt/${pid}.pxusr`;
    entry.pxusr_bytes = pxusrBytes.length;
    entry.pxusr_sha256 = crypto.createHash("sha256").update(pxusrBytes).digest("hex");
  }
  packages.push(entry);
}

for (const p of packages) {
  for (const dep of p.depends) {
    if (!seen.has(dep)) throw new Error(`${p.id} depends on unknown package ${dep}`);
  }
}

fs.writeFileSync(
  path.join(ROOT, "index.json"),
  JSON.stringify({ schemaVersion: 3, generatedAt: new Date().toISOString(), abi: 3, arch: "aarch64", packages }, null, 2) + "\n"
);

const confLines = ["# Pixel OS pxpkg repository index v3 (auto-generated)"];
for (const p of packages) {
  const deps = p.depends.length ? p.depends.join(",") : "-";
  const cfgInline = p.default_config.replace(/\n/g, ";");
  confLines.push(`pkg|${p.id}|${p.version}|${p.category}|0|${deps}|${p.description}|${p.src}|${cfgInline}|${p.prebuilt_sha256}`);
}
fs.writeFileSync(path.join(ROOT, "index.conf"), confLines.join("\n") + "\n");
console.log(`Built repository index for ${packages.length} C/C++ packages.`);
