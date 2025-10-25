# master Makefile

.PHONY: irix bsd all clean

# Default target
all:
	@echo "Specify a platform: make irix or make bsd"

# Dispatch targets
irix:
	$(MAKE) -f Makefile.irix

bsd:
	$(MAKE) -f Makefile.bsd

clean:
	$(MAKE) -f Makefile.irix clean
	$(MAKE) -f Makefile.bsd clean
