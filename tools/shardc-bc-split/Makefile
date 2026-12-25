LLVM_CONFIG ?= llvm-config
CXX ?= clang++
LLVM_MAJOR := $(shell $(LLVM_CONFIG) --version | cut -d. -f1)
LLVM_INCLUDEDIR := $(shell $(LLVM_CONFIG) --includedir)
LLVM_LIBDIR := $(shell $(LLVM_CONFIG) --libdir)
LLVM_CXXFLAGS_RAW := $(shell $(LLVM_CONFIG) --cxxflags)
LLVM_CXXFLAGS := $(filter-out -I%,$(LLVM_CXXFLAGS_RAW)) -isystem $(LLVM_INCLUDEDIR)
RPATH_FLAGS ?= -Wl,-rpath,$(LLVM_LIBDIR)
EXTRA_LDFLAGS ?=
PREFIX ?= /usr/local

CXXFLAGS := -O3 -std=c++17 -pthread -Wall -Wextra $(LLVM_CXXFLAGS)
LDFLAGS := $(shell $(LLVM_CONFIG) --ldflags --libs core bitreader bitwriter transformutils ipo analysis passes support --link-shared) $(RPATH_FLAGS) $(EXTRA_LDFLAGS)

.PHONY: all clean install

all: shardc-bc-split

ifneq ($(filter clean,$(MAKECMDGOALS)),)
shardc-bc-split: clean
endif

shardc-bc-split: shardc_bc_split.cpp
	$(CXX) $(CXXFLAGS) $< -o $@ $(LDFLAGS)

clean:
	rm -f shardc-bc-split

install: shardc-bc-split
	install -Dm755 shardc-bc-split $(DESTDIR)$(PREFIX)/bin/shardc-bc-split-$(LLVM_MAJOR)
