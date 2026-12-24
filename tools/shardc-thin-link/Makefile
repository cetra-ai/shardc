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

CXXFLAGS := -O3 -std=c++17 -Wall -Wextra -pthread $(LLVM_CXXFLAGS)
LDFLAGS := $(shell $(LLVM_CONFIG) --ldflags --libs core object bitreader bitwriter lto ipo analysis support --link-shared) -lpthread $(RPATH_FLAGS) $(EXTRA_LDFLAGS)

SRCS := main.cpp manifest.cpp parallel_import.cpp resolver.cpp summary_cache.cpp thin_link.cpp
OBJS := $(SRCS:.cpp=.o)
DEPS := $(OBJS:.o=.d)

.PHONY: all clean install

all: shardc-thin-link

ifneq ($(filter clean,$(MAKECMDGOALS)),)
shardc-thin-link: clean
endif

%.o: %.cpp
	$(CXX) $(CXXFLAGS) -MMD -MP -c $< -o $@

shardc-thin-link: $(OBJS)
	$(CXX) $(CXXFLAGS) $(OBJS) -o $@ $(LDFLAGS)

clean:
	rm -f shardc-thin-link $(OBJS) $(DEPS)

install: shardc-thin-link
	install -Dm755 shardc-thin-link $(DESTDIR)$(PREFIX)/bin/shardc-thin-link-$(LLVM_MAJOR)

-include $(DEPS)
