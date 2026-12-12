"""Unit tests for the four upstream formats adkit has to understand."""
from __future__ import annotations

import adkit


def test_split_frontmatter_reads_the_block_and_keeps_the_body():
    data, body = adkit.split_frontmatter("---\nk: v\n---\ntext\n")
    assert data == {"k": "v"}
    assert body == "text"


def test_split_frontmatter_tolerates_missing_or_broken_blocks():
    assert adkit.split_frontmatter("no frontmatter\n") == ({}, "no frontmatter\n")
    # unterminated block: give the whole document back untouched
    data, body = adkit.split_frontmatter("---\nk: v\n")
    assert data == {} and body == "---\nk: v\n"


def test_gtfobins_pages_become_entries_with_context_variants(sources):
    entries = adkit.load_gtfobins(sources / "gtfobins")
    assert [e.name for e in entries] == ["awk"]
    entry = entries[0]
    assert entry.source == "gtfobins" and entry.platform == "linux"
    assert entry.description == "pattern scanning and processing"
    assert entry.meta["aliases"] == ["gawk"]
    assert entry.meta["url"].endswith("/gtfobins/awk/")

    shell = next(t for t in entry.techs if t.kind == "shell")
    assert shell.command == 'awk \'BEGIN {system("/bin/sh")}\''
    assert shell.mitre == "T1059.004"
    assert shell.contexts == "sudo, suid"
    assert set(shell.variants) == {"sudo", "suid"}
    assert shell.notes == "escapes to a shell"

    exec_tech = next(t for t in entry.techs if t.kind == "exec")
    assert exec_tech.mitre == "T1059"


def test_lolbas_yml_becomes_one_entry_with_commands(sources):
    entries = adkit.load_lolbas(sources / "lolbas")
    assert len(entries) == 1
    entry = entries[0]
    assert entry.name == "Certutil.exe"
    assert entry.platform == "windows"
    assert entry.meta["paths"] == [r"C:\Windows\System32\certutil.exe"]
    # upstream writes the OS list as one comma-separated string
    assert entry.meta["os"] == ["Windows 10, Windows 11"]
    assert entry.meta["url"] == (
        "https://lolbas-project.github.io/lolbas/Binaries/certutil/")
    tech = entry.techs[0]
    assert tech.kind == "Download"
    assert tech.contexts == "User"
    assert tech.mitre == "T1105"
    assert "privileges: User" in tech.notes


def test_lolbas_skips_broken_yaml_without_failing_the_build(sources, capsys):
    (sources / "lolbas" / "yml" / "Binaries" / "broken.yml").write_text("Name: [unclosed")
    entries = adkit.load_lolbas(sources / "lolbas")
    assert [e.name for e in entries] == ["Certutil.exe"]
    assert "skipped broken.yml" in capsys.readouterr().err


def test_wadcoms_recipes_and_facets(sources):
    entries, facets = adkit.load_wadcoms(sources / "wadcoms")
    assert len(entries) == 1
    entry = entries[0]
    assert entry.name == "GetNPUsers"
    assert entry.meta["items"] == ["no_creds"]
    assert entry.meta["services"] == ["LDAP"]
    assert entry.meta["attacks"] == ["Enumeration"]
    assert entry.techs[0].command == "GetNPUsers.py test.local/ -dc-ip 10.10.10.1 -request"

    kinds = sorted(f[0] for f in facets)
    assert kinds == ["attacks", "items", "items", "services"]
    assert ("items", "hash", "Hash", "An NT hash.") in facets


def test_markdown_keeps_code_blocks_and_drops_noise(sources):
    entries = adkit.load_markdown(sources / "hacktricks", "hacktricks")
    assert len(entries) == 1
    entry = entries[0]
    assert entry.name == "Docker privesc"
    assert entry.platform == "linux"
    # bash block + unlabelled block; mermaid is prose, not commands
    assert [t.command for t in entry.techs] == [
        "docker run -v /:/mnt --rm -it alpine chroot /mnt sh",
        "plain block, no language",
    ]
    assert entry.techs[0].kind == "Mount"
    assert entry.meta["path"] == "linux-hardening/privilege-escalation/docker.md"
    assert "/blob/master/src/" in entry.meta["url"]


def test_markdown_skips_pages_without_commands(sources):
    (sources / "hacktricks" / "src" / "prose.md").write_text("# Only prose\n\nNo code here.\n")
    names = [e.name for e in adkit.load_markdown(sources / "hacktricks", "hacktricks")]
    assert names == ["Docker privesc"]


def test_markdown_platform_comes_from_the_path(sources):
    internal = adkit.load_markdown(sources / "internal", "internal")
    recipes = adkit.load_markdown(sources / "hackerrecipes", "hackerrecipes")
    assert internal[0].platform == "windows"
    assert recipes[0].platform == ""


def test_every_markdown_shim_reads_its_own_content_root(sources):
    assert adkit.load_hacktricks(sources / "hacktricks")[0].source == "hacktricks"
    assert adkit.load_payloads(sources / "payloads")[0].source == "payloads"
    assert adkit.load_internal(sources / "internal")[0].source == "internal"
    assert adkit.load_hackerrecipes(sources / "hackerrecipes")[0].source == "hackerrecipes"


def test_missing_source_points_at_the_build_command(sources):
    import pytest

    with pytest.raises(SystemExit, match="build"):
        adkit.load_shim("not-cloned", adkit.load_gtfobins)
