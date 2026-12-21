# Offline materials for OpenDRP connectors

In the image, use /usr/share/doc/opendrp. This directory accompanies the
first distribution of the image. It works without Git, an account or a
connection to an upstream service. Preserve it when copying the image.

- LICENSE, LICENSING.md and NOTICE cover the OpenDRP parts, adaptations
  and exclusions. source.zip contains this adapter and its build inputs.
  The five Python modules under sdk/ are the installed SDK sources.
  Its separate requirements and portable tests are included there.
- runtime.json identifies Debian binary packages and source groups, Python
  distributions, embedded libraries, notices and reviewed file hashes.
  Original files remain under /usr/share/doc, /usr/share/common-licenses
  and /usr/local/lib/python3.12. Read Debian copyright files per component.
  OS programs and libraries are separate packages, not licensed under ELv2.
  Python modules shipped as source retain their respective terms.
  See python/ for additional pip, ensurepip and setuptools attributions,
  including the Windows launcher resources, and terms/ for license texts.
- sources.zip is the companion source collection. sources.json maps each
  group to file names, origins and SHA-256 digests. Source distributions
  include embedded code and the applicable patches and build recipes.
  See the two certifi versions and the setuptools sources for MPL files,
  including validate-pyproject. Keep those files available under their
  original terms. This distribution does not edit those components.

To check a copy offline, run the following from this directory in a fresh
working copy. Use a writable empty directory for source extraction.

    sha256sum -c SHA256SUMS
    python -m zipfile -t source.zip
    python -m zipfile -e sources.zip extracted
    python -c 'import json; print("\n".join(h+"  extracted/"+n for group in json.load(open("sources.json")).values() for n, url, h in group))' | sha256sum -c -

Keep each Debian .dsc beside its matching archives. Use dpkg-source -x on
that .dsc, then inspect debian/rules and debian/patches before rebuilding
with dpkg-buildpackage in an isolated Debian environment. For Python
packages unpack the exact source distribution identified in sources.json.
The installed pure Python modules are also directly readable in the image.

LGPL libraries, including vendored autocommand, remain separately replaceable.
You may modify them and reverse engineer the combination to debug changes
to those libraries. Mount an interface-compatible replacement at the original
library path in a local container. Check the selected module path and run
the portable tests with networking disabled before use. Preserve the
applicable notices, sources and replacement rights when redistributing.
