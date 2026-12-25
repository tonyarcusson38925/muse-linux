"""Extracts Muse frontend assets (hatch/index.html, metaconfig, i18n, fonts) from DMG or MSIX."""

from __future__ import annotations

import io
import json
import os
import shutil
import subprocess
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

from .config import assets_dir


@dataclass(frozen=True)
class AssetBundle:
    root: Path
    index_html: Path
    metaconfig_json: Path
    i18n_dir: Path
    fonts_dir: Path

    @property
    def is_valid(self) -> bool:
        return self.index_html.is_file() and self.index_html.stat().st_size > 1_000_000

    def load_metaconfig(self) -> dict:
        if not self.metaconfig_json.is_file():
            return {}
        try:
            return json.loads(self.metaconfig_json.read_text(encoding="utf-8"))
        except Exception:
            return {}

    def load_i18n(self, locale: str) -> dict:
        candidates = [locale, locale.replace("-", "_"), locale.split("-")[0]]
        for name in candidates:
            path = self.i18n_dir / f"{name}.json"
            if path.is_file():
                try:
                    data = json.loads(path.read_text(encoding="utf-8"))
                    if isinstance(data, dict):
                        # Web i18n files wrap translations under `{ "<locale>": { "<hash>": "<text>" } }`;
                        # window.__HATCH_I18N__[locale] expects the unwrapped inner dictionary.
                        inner = data.get(name)
                        if isinstance(inner, dict):
                            return inner
                        if len(data) == 1:
                            only_val = next(iter(data.values()))
                            if isinstance(only_val, dict):
                                return only_val
                        return data
                except Exception:
                    return {}
        return {}

    @property
    def has_web_i18n(self) -> bool:
        zh = self.i18n_dir / "zh_CN.json"
        return zh.is_file() and zh.stat().st_size > 100_000


def default_bundle(target: Path | None = None) -> AssetBundle:
    root = target or assets_dir()
    return AssetBundle(
        root=root,
        index_html=root / "index.html",
        metaconfig_json=root / "metaconfig.json",
        i18n_dir=root / "i18n",
        fonts_dir=root / "fonts",
    )


def _extract_from_msix_zip(mz: zipfile.ZipFile, out: Path) -> AssetBundle:
    out.mkdir(parents=True, exist_ok=True)
    i18n_out = out / "i18n"
    fonts_out = out / "fonts"
    i18n_out.mkdir(exist_ok=True)
    fonts_out.mkdir(exist_ok=True)

    for info in mz.infolist():
        fn = info.filename
        if fn == "Embed/hatch/index.html":
            (out / "index.html").write_bytes(mz.read(fn))
        elif fn == "Embed/hatch/metaconfig.json":
            (out / "metaconfig.json").write_bytes(mz.read(fn))
        elif fn.startswith("Embed/hatch/i18n/") and not fn.startswith("Embed/hatch/i18n/app/") and fn.endswith(".json"):
            (i18n_out / Path(fn).name).write_bytes(mz.read(fn))
        elif fn.startswith("Assets/Fonts/") and fn.endswith((".ttf", ".woff2")):
            (fonts_out / Path(fn).name).write_bytes(mz.read(fn))

    return default_bundle(out)


def extract_from_msixbundle(bundle_path: Path, target: Path | None = None) -> AssetBundle:
    out = target or assets_dir()
    with zipfile.ZipFile(bundle_path) as z:
        msix_names = [n for n in z.namelist() if n.endswith(".msix") and "x64" in n]
        if not msix_names:
            msix_names = [n for n in z.namelist() if n.endswith(".msix")]
        if not msix_names:
            raise ValueError(f"No .msix package found in {bundle_path}")
        msix_bytes = z.read(msix_names[0])
    with zipfile.ZipFile(io.BytesIO(msix_bytes)) as mz:
        return _extract_from_msix_zip(mz, out)


def extract_from_msix(msix_path: Path, target: Path | None = None) -> AssetBundle:
    out = target or assets_dir()
    with zipfile.ZipFile(msix_path) as mz:
        return _extract_from_msix_zip(mz, out)


def extract_from_dmg(dmg_path: Path, target: Path | None = None) -> AssetBundle:
    out = target or assets_dir()
    out.mkdir(parents=True, exist_ok=True)
    seven_z = shutil.which("7z")
    if not seven_z:
        raise RuntimeError("7z is required to extract macOS DMG installers")

    staging = out / ".dmg_tmp"
    if staging.exists():
        shutil.rmtree(staging)
    staging.mkdir(parents=True)
    try:
        subprocess.run(
            [
                seven_z,
                "x",
                "-y",
                f"-o{staging}",
                str(dmg_path),
                "Muse Installer/Muse.app/Contents/Resources/hatch/index.html",
                "Muse Installer/Muse.app/Contents/Resources/hatch/metaconfig.json",
                "Muse Installer/Muse.app/Contents/Resources/Fonts/*",
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        res = staging / "Muse Installer/Muse.app/Contents/Resources"
        shutil.copy2(res / "hatch/index.html", out / "index.html")
        shutil.copy2(res / "hatch/metaconfig.json", out / "metaconfig.json")
        fonts_out = out / "fonts"
        fonts_out.mkdir(exist_ok=True)
        for f in (res / "Fonts").glob("*"):
            if f.is_file():
                shutil.copy2(f, fonts_out / f.name)
        (out / "i18n").mkdir(exist_ok=True)
    finally:
        shutil.rmtree(staging, ignore_errors=True)
    return default_bundle(out)


def extract_from_extracted_dir(src_dir: Path, target: Path | None = None) -> AssetBundle:
    out = target or assets_dir()
    out.mkdir(parents=True, exist_ok=True)
    candidates = [
        (src_dir / "Embed/hatch/index.html", src_dir / "Embed/hatch/metaconfig.json", src_dir / "Embed/hatch/i18n", src_dir / "Assets/Fonts"),
        (src_dir / "Muse Installer/Muse.app/Contents/Resources/hatch/index.html", src_dir / "Muse Installer/Muse.app/Contents/Resources/hatch/metaconfig.json", None, src_dir / "Muse Installer/Muse.app/Contents/Resources/Fonts"),
    ]
    for idx, mc, i18n, fonts in candidates:
        if idx.is_file():
            shutil.copy2(idx, out / "index.html")
            if mc and mc.is_file():
                shutil.copy2(mc, out / "metaconfig.json")
            i18n_out = out / "i18n"
            i18n_out.mkdir(exist_ok=True)
            if i18n and i18n.is_dir():
                for f in i18n.glob("*.json"):
                    shutil.copy2(f, i18n_out / f.name)
            fonts_out = out / "fonts"
            fonts_out.mkdir(exist_ok=True)
            if fonts and fonts.is_dir():
                for f in fonts.glob("*"):
                    if f.is_file() and f.suffix in (".ttf", ".woff2"):
                        shutil.copy2(f, fonts_out / f.name)
            return default_bundle(out)
    raise FileNotFoundError(f"Could not locate Muse hatch/index.html inside {src_dir}")


def extract_from_source(source: Path, target: Path | None = None) -> AssetBundle:
    name = source.name.lower()
    if source.is_dir():
        return extract_from_extracted_dir(source, target)
    if name.endswith(".msixbundle"):
        return extract_from_msixbundle(source, target)
    if name.endswith(".msix"):
        return extract_from_msix(source, target)
    if name.endswith(".dmg"):
        return extract_from_dmg(source, target)
    raise ValueError(f"Unsupported installer format: {source}")


def auto_discover_sources(search_roots: Iterable[Path] | None = None) -> list[Path]:
    roots = list(search_roots) if search_roots else [
        Path.cwd(),
        Path(__file__).resolve().parents[2],
    ]
    found: list[Path] = []
    seen: set[Path] = set()
    for root in roots:
        if not root.exists():
            continue
        for rel in (
            "extracted/windows",
            "extracted/macos",
            "musewindows",
        ):
            p = root / rel
            if p.exists():
                if rel.startswith("extracted/"):
                    rp = p.resolve()
                    if rp not in seen:
                        seen.add(rp)
                        found.append(p)
                else:
                    for ext in ("*.Msixbundle", "*.msixbundle", "*.msix"):
                        for item in p.glob(ext):
                            rp = item.resolve()
                            if rp not in seen:
                                seen.add(rp)
                                found.append(item)
        for item in root.glob("Muse-*.dmg"):
            rp = item.resolve()
            if rp not in seen:
                seen.add(rp)
                found.append(item)
    return found


def ensure_assets(source: Path | None = None, target: Path | None = None) -> AssetBundle:
    bundle = default_bundle(target)
    if source is not None:
        return extract_from_source(source, target)
    if bundle.is_valid and bundle.has_web_i18n:
        return bundle
    for candidate in auto_discover_sources():
        try:
            extracted = extract_from_source(candidate, target)
            if extracted.is_valid and extracted.has_web_i18n:
                return extracted
        except Exception:
            continue
    if bundle.is_valid:
        return bundle
    raise FileNotFoundError(
        "Muse frontend assets not found. Run with --extract-from <Muse.dmg | Facebook.Muse.Msixbundle>."
    )
