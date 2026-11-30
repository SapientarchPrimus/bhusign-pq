CC ?= gcc
CFLAGS ?= -O2 -std=c11 -Wall -Wextra -Werror
SRC = src/sha256.c src/util.c src/lmots.c src/lms.c src/hss.c src/keystore.c src/attack.c
OBJ = $(SRC:.c=.o)

all: bin/bhusign bin/test_all

bin:
	mkdir -p bin

bin/bhusign: $(OBJ) src/main.c | bin
	$(CC) $(CFLAGS) -o $@ src/main.c $(OBJ) -lm

bin/test_all: $(OBJ) tests/test_all.c tests/vectors.h | bin
	$(CC) $(CFLAGS) -o $@ tests/test_all.c $(OBJ)

test: bin/test_all
	./bin/test_all

clean:
	rm -rf bin $(OBJ)

.PHONY: all test clean
