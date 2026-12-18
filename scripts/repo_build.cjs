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
let sdkDir = path.join(ROOT, "..", "modules", "sdk");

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

function buildPxusr(meta, pkgDir) {
  const spec = meta.user;
  if (!spec || !spec.src || !Number.isInteger(spec.capabilities) ||
      !Number.isInteger(spec.max_pages) || !Number.isInteger(spec.stack_pages)) {
    throw new Error(`${meta.id} has an invalid isolated user bundle manifest`);
  }
  const prefix = findCross();
  const sources = [path.join(pkgDir, spec.src), ...(spec.sources || meta.sources || []).map((s) => path.join(pkgDir, s))];
  const includeDirs = [sdkDir, path.join(sdkDir, "include"), ...(spec.include_dirs || meta.include_dirs || []).map((d) => path.join(pkgDir, d))];
  const tmp = fs.mkdtempSync("/tmp/pxusr-build-");
  try {
    const objects = [];
    const crt = path.join(tmp, "user_crt0.o");
    execFileSync(prefix + "gcc", ["-c", path.join(sdkDir, "user_crt0.S"), "-o", crt,
      "-ffreestanding", "-fno-pie", "-mcpu=cortex-a53"], { stdio: "inherit" });
    objects.push(crt);
    for (let i = 0; i < sources.length; i++) {
      const source = sources[i];
      if (!fs.existsSync(source)) throw new Error(`${meta.id} missing EL0 source ${source}`);
      const cpp = /\.(cpp|cc|cxx)$/i.test(source);
      const compiler = prefix + (cpp ? "g++" : "gcc");
      const obj = path.join(tmp, `${String(i).padStart(3, "0")}.o`);
      const flags = ["-c", source, "-o", obj, ...includeDirs.flatMap((d) => ["-I", d]),
        ...(spec.defines || meta.defines || []), "-ffreestanding", "-fno-builtin", "-nostdlib", "-O2", "-Wall", "-Wextra",
        "-fvisibility=hidden", "-ffunction-sections", "-fdata-sections", "-mcpu=cortex-a53",
        ...(cpp ? ["-std=c++17", "-fno-exceptions", "-fno-rtti", "-fno-threadsafe-statics"] : ["-std=gnu11"]),
      ];
      execFileSync(compiler, flags, { stdio: "inherit" });
      objects.push(obj);
    }
    const elfPath = path.join(tmp, "user.elf");
    execFileSync(prefix + "ld", ["--gc-sections", "-T", path.join(sdkDir, "user_link.ld"), "-o", elfPath, ...objects],
      { stdio: "inherit" });
    const elf = fs.readFileSync(elfPath);
    if (elf.length > 2 * 1024 * 1024 - 48) throw new Error(`${meta.id} EL0 image exceeds PXUSR1 limit`);
    const header = Buffer.alloc(48);
    Buffer.from("PXUSR1\0\0", "ascii").copy(header, 0);
    header.writeUInt32LE(48, 8);
    header.writeUInt32LE(183, 12);
    header.writeUInt32LE(1, 16);
    header.writeUInt32LE(spec.capabilities, 20);
    header.writeUInt32LE(spec.max_pages, 24);
    header.writeUInt32LE(spec.stack_pages, 28);
    header.writeUInt32LE(elf.length, 32);
    return Buffer.concat([header, elf]);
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
  if (!meta.user) throw new Error(`${pid} has no isolated PXUSR1 runtime; refusing to publish a native module`);
  if (!meta.src || !fs.existsSync(srcPath)) throw new Error(`${pid} missing src ${meta.src}`);
  const srcBytes = fs.readFileSync(srcPath);
  if (!srcBytes.includes("pixel_module_init") || !srcBytes.includes("pixel_module_describe")) {
    throw new Error(`${pid} missing required ABI entrypoints`);
  }
  const cfgPath = path.join(pkgDir, "config.conf");
  const cfg = fs.existsSync(cfgPath) ? fs.readFileSync(cfgPath, "utf8").trim() : "";
  const pbPath = path.join(PREBUILT_DIR, `${pid}.pxelf3`);
  const puPath = path.join(PREBUILT_DIR, `${pid}.pxusr`);
  if (buildPrebuilt && (!only || only === pid)) {
    fs.mkdirSync(PREBUILT_DIR, { recursive: true });
    fs.writeFileSync(puPath, buildPxusr(meta, pkgDir));
    if (fs.existsSync(pbPath)) fs.unlinkSync(pbPath);
  }
  const safeRuntime = true;
  const pxusrBytes = fs.readFileSync(puPath);
  if (pxusrBytes.length < 48 || !pxusrBytes.subarray(0, 8).equals(Buffer.from("PXUSR1\0\0")))
    throw new Error(`${pid} invalid PXUSR1 bundle`);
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
    runtime: safeRuntime ? "pxusr1" : "disabled-native",
    portable_dir: `/opt/modules/${pid}`,
  };
  if (safeRuntime) {
    entry.pxusr = `prebuilt/${pid}.pxusr`;
    entry.pxusr_bytes = pxusrBytes.length;
    entry.pxusr_sha256 = crypto.createHash("sha256").update(pxusrBytes).digest("hex");
    entry.user_capabilities = meta.user.capabilities;
    entry.user_max_pages = meta.user.max_pages;
    entry.user_stack_pages = meta.user.stack_pages;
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
  confLines.push(`pkg|${p.id}|${p.version}|${p.category}|0|${deps}|${p.description}|${p.src}|${cfgInline}|${p.prebuilt_sha256 || "-"}|${p.pxusr_sha256 || "-"}|${p.runtime || "disabled-native"}|${p.user_capabilities || 0}`);
}
fs.writeFileSync(path.join(ROOT, "index.conf"), confLines.join("\n") + "\n");

function cstr(s) { return JSON.stringify(String(s || "")); }
const header = [
  "/* Auto-generated isolated PXUSR1 bundles and catalog. */",
  "#pragma once",
  "#include <stdint.h>",
];
for (const p of packages) {
  const bytes = fs.readFileSync(path.join(ROOT, p.pxusr));
  const vals = [];
  for (let i = 0; i < bytes.length; i++) vals.push(`0x${bytes[i].toString(16).padStart(2, "0")}`);
  header.push(`static const uint8_t kBuiltinPxusr_${p.id}[] = {${vals.join(",")}};`);
}
header.push("struct BuiltinPxusr { const char *id; const uint8_t *data; unsigned len; };");
header.push("static const BuiltinPxusr kBuiltinPxusr[] = {");
for (const p of packages) header.push(`    {${cstr(p.id)}, kBuiltinPxusr_${p.id}, sizeof(kBuiltinPxusr_${p.id})},`);
header.push("};");
header.push("struct BuiltinCatalogPkg { const char *id; const char *version; const char *category; const char *description; const char *depends; const char *src_name; const char *pxusr_sha256; unsigned user_capabilities; };");
header.push("static const BuiltinCatalogPkg kBuiltinCatalog[] = {");
for (const p of packages) header.push(`    {${cstr(p.id)}, ${cstr(p.version)}, ${cstr(p.category)}, ${cstr(p.description)}, ${cstr(p.depends.join(","))}, ${cstr(path.basename(p.src))}, ${cstr(p.pxusr_sha256)}, ${p.user_capabilities}u},`);
header.push("};", "");
const builtinHeader = path.join(ROOT, "..", "backend", "pxpkg_builtin.h");
if (fs.existsSync(path.dirname(builtinHeader))) fs.writeFileSync(builtinHeader, header.join("\n"));
console.log(`Built repository index for ${packages.length} C/C++ packages.`);
