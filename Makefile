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

CFLAGS := -Wall -Wextra -Wshadow -fshort-enums -fpic -O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2 -fstack-protector-strong
# The macOS linker has no -z options: build there with make LDFLAGS=
LDFLAGS := -Wl,-z,relro,-z,now
# BSD make does not predefine RM
RM = rm -f

# Without .PHONY the tests/ directory makes the tests target look up to date
.PHONY: all build tests example clean

all: build tests example

build: libs/libproxyprotocol.so

libs/libproxyprotocol.so: src/proxy_protocol.o
	mkdir -p libs
	$(CC) ${LDFLAGS} -shared -o $@ src/proxy_protocol.o

src/proxy_protocol.o: src/proxy_protocol.c src/proxy_protocol.h
	$(CC) ${CFLAGS} -c -o $@ src/proxy_protocol.c

tests: tests/test_libproxyprotocol
	LD_LIBRARY_PATH=libs/ tests/test_libproxyprotocol

tests/test_libproxyprotocol: tests/test.o libs/libproxyprotocol.so
	$(CC) -Llibs/ ${CFLAGS} ${LDFLAGS} -o $@ tests/test.o -lproxyprotocol

tests/test.o: tests/test.c src/proxy_protocol.h
	$(CC) ${CFLAGS} -c -o $@ tests/test.c

example: examples/client_server
	LD_LIBRARY_PATH=libs/ examples/client_server

examples/client_server: examples/client_server.o libs/libproxyprotocol.so
	$(CC) -Llibs/ ${CFLAGS} ${LDFLAGS} -o $@ examples/client_server.o -lproxyprotocol

examples/client_server.o: examples/client_server.c src/proxy_protocol.h
	$(CC) ${CFLAGS} -c -o $@ examples/client_server.c

clean:
	$(RM) src/*.o libs/libproxyprotocol.so
	$(RM) tests/*.o tests/test_libproxyprotocol
	$(RM) examples/*.o examples/client_server
