GO ?= go
.PHONY: test build vet install
build:
	$(GO) build -o tyrecon ./cmd/tyrecon
test:
	$(GO) test ./...
vet:
	$(GO) vet ./...

# install builds the binary into ~/.local/bin.
install:
	mkdir -p $(HOME)/.local/bin
	$(GO) build -trimpath -o $(HOME)/.local/bin/tyrecon ./cmd/tyrecon
	@echo "Instalado: ejecute 'tyrecon' para abrir la interfaz"
