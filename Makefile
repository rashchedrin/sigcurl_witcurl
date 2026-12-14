# The standard targets packagers expect.
#   make            build dist/ (plain JavaScript, no runtime build tools)
#   make check      run the test suite (needs bubblewrap)
#   make install    install under $(DESTDIR)$(PREFIX)

PREFIX ?= /usr/local
DESTDIR ?=
VERSION := $(shell cat VERSION)
SHARE := $(DESTDIR)$(PREFIX)/share/sigcurl

.PHONY: all build check install uninstall clean dist-tarball

all: build

build:
	node tools/build.mjs dist

# a prebuilt dist/ (as in a release tarball) is used as is
dist/bin/sigcurl:
	node tools/build.mjs dist

check:
	node --test test/*.test.ts

install: dist/bin/sigcurl
	install -d $(SHARE) $(DESTDIR)$(PREFIX)/bin $(DESTDIR)$(PREFIX)/share/doc/sigcurl
	cp -r dist/src dist/laws dist/bin dist/package.json $(SHARE)/
	ln -sf ../share/sigcurl/bin/sigcurl $(DESTDIR)$(PREFIX)/bin/sigcurl
	ln -sf ../share/sigcurl/bin/witcurl $(DESTDIR)$(PREFIX)/bin/witcurl
	install -m 644 README.md INSTALL.md LICENSE docs/DESIGN.md docs/PACKAGING.md $(DESTDIR)$(PREFIX)/share/doc/sigcurl/

uninstall:
	rm -rf $(SHARE) $(DESTDIR)$(PREFIX)/bin/sigcurl $(DESTDIR)$(PREFIX)/bin/witcurl $(DESTDIR)$(PREFIX)/share/doc/sigcurl

# the release tarball every package builds from: the git tree plus a
# prebuilt dist/, packed reproducibly (sorted, fixed owner and mtime)
dist-tarball: build
	rm -rf .rel && mkdir .rel
	git archive --prefix=sigcurl-$(VERSION)/ HEAD | tar -x -C .rel
	cp -r dist .rel/sigcurl-$(VERSION)/
	tar -C .rel --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$$(git log -1 --format=%ct)" -cf - sigcurl-$(VERSION) | gzip -n > sigcurl-$(VERSION).tar.gz
	rm -rf .rel

clean:
	rm -rf dist sigcurl-*.tar.gz*
