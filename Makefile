#
# libproxyprotocol is an ANSI C library to parse and create PROXY protocol v1 and v2 headers
# Copyright (C) 2022  Kosmas Valianos (kosmas.valianos@gmail.com)
#
# The libproxyprotocol library is free software: you can redistribute it and/or modify
# it under the terms of the GNU Lesser General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# The libproxyprotocol library is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU Lesser General Public License for more details.
#
# You should have received a copy of the GNU Lesser General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.
#

# CFLAGS, CPPFLAGS and LDFLAGS given by the user or a build system are
# honoured, the flags the library needs are always added
CFLAGS ?= -O2
ALL_CFLAGS = -Wall -Wextra -Wshadow -fshort-enums -fpic $(CPPFLAGS) $(CFLAGS)

# The version is taken from src/proxy_protocol.h, the major version is
# the SOVERSION and has to be increased whenever the ABI changes in an
# incompatible way
VERSION != awk '/^\#define PP_VERSION_(MAJOR|MINOR|PATCH) /{ v = v s $$3; s = "." } END { print v }' src/proxy_protocol.h
SOVERSION != awk '/^\#define PP_VERSION_MAJOR /{ print $$3 }' src/proxy_protocol.h
LIB = libproxyprotocol.so
SONAME = $(LIB).$(SOVERSION)
REALNAME = $(LIB).$(VERSION)

PREFIX ?= /usr/local
LIBDIR ?= $(PREFIX)/lib
INCLUDEDIR ?= $(PREFIX)/include
# BSD make does not predefine RM
RM = rm -f

# Without .PHONY the tests/ directory makes the tests target look up to date
.PHONY: all build tests example install clean

all: build tests example

build: libs/$(LIB)

libs/$(REALNAME): src/proxy_protocol.o
	mkdir -p libs
	$(CC) $(LDFLAGS) -shared -Wl,-soname,$(SONAME) -o $@ src/proxy_protocol.o

libs/$(LIB): libs/$(REALNAME)
	ln -sf $(REALNAME) libs/$(SONAME)
	ln -sf $(REALNAME) libs/$(LIB)

install: build
	mkdir -p $(DESTDIR)$(LIBDIR) $(DESTDIR)$(INCLUDEDIR)
	cp libs/$(REALNAME) $(DESTDIR)$(LIBDIR)/
	ln -sf $(REALNAME) $(DESTDIR)$(LIBDIR)/$(SONAME)
	ln -sf $(REALNAME) $(DESTDIR)$(LIBDIR)/$(LIB)
	cp src/proxy_protocol.h $(DESTDIR)$(INCLUDEDIR)/

src/proxy_protocol.o: src/proxy_protocol.c src/proxy_protocol.h
	$(CC) $(ALL_CFLAGS) -c -o $@ src/proxy_protocol.c

tests: tests/test_libproxyprotocol
	LD_LIBRARY_PATH=libs/ tests/test_libproxyprotocol

tests/test_libproxyprotocol: tests/test.o libs/libproxyprotocol.so
	$(CC) -Llibs/ $(ALL_CFLAGS) -o $@ tests/test.o -lproxyprotocol

tests/test.o: tests/test.c src/proxy_protocol.h
	$(CC) $(ALL_CFLAGS) -c -o $@ tests/test.c

example: examples/client_server
	LD_LIBRARY_PATH=libs/ examples/client_server

examples/client_server: examples/client_server.o libs/libproxyprotocol.so
	$(CC) -Llibs/ $(ALL_CFLAGS) -o $@ examples/client_server.o -lproxyprotocol

examples/client_server.o: examples/client_server.c src/proxy_protocol.h
	$(CC) $(ALL_CFLAGS) -c -o $@ examples/client_server.c

clean:
	$(RM) src/*.o libs/$(LIB) libs/$(SONAME) libs/$(REALNAME)
	$(RM) tests/*.o tests/test_libproxyprotocol
	$(RM) examples/*.o examples/client_server
