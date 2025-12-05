# OSQuery Security Tool Makefile

.PHONY: build test clean install help deps lint

# Variables
BINARY_NAME=osquery-security
MAIN_PATH=./cmd/osquery-security
BUILD_DIR=build
VERSION?=1.0.0
LDFLAGS=-ldflags="-s -w -X main.version=$(VERSION)"

# Default target
all: deps test build

# Build the application
build: clean
	@echo "Building $(BINARY_NAME)..."
	@mkdir -p $(BUILD_DIR)
	CGO_ENABLED=0 go build $(LDFLAGS) -o $(BUILD_DIR)/$(BINARY_NAME) $(MAIN_PATH)
	@echo "Build complete: $(BUILD_DIR)/$(BINARY_NAME)"

# Build for multiple platforms
build-all: clean
	@echo "Building for multiple platforms..."
	@mkdir -p $(BUILD_DIR)
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build $(LDFLAGS) -o $(BUILD_DIR)/$(BINARY_NAME)-linux-amd64 $(MAIN_PATH)
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build $(LDFLAGS) -o $(BUILD_DIR)/$(BINARY_NAME)-linux-arm64 $(MAIN_PATH)
	CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build $(LDFLAGS) -o $(BUILD_DIR)/$(BINARY_NAME)-darwin-amd64 $(MAIN_PATH)
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build $(LDFLAGS) -o $(BUILD_DIR)/$(BINARY_NAME)-darwin-arm64 $(MAIN_PATH)
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build $(LDFLAGS) -o $(BUILD_DIR)/$(BINARY_NAME)-windows-amd64.exe $(MAIN_PATH)
	@echo "Multi-platform build complete"

# Install dependencies
deps:
	@echo "Installing dependencies..."
	go mod download
	go mod verify

# Run tests
test:
	@echo "Running tests..."
	go test -race -coverprofile=coverage.out -covermode=atomic ./...

# Run tests with verbose output
test-verbose:
	@echo "Running tests with verbose output..."
	go test -v -race -coverprofile=coverage.out -covermode=atomic ./...

# View test coverage
coverage: test
	go tool cover -html=coverage.out

# Run linter
lint:
	@echo "Running linter..."
	golangci-lint run

# Clean build artifacts
clean:
	@echo "Cleaning build artifacts..."
	rm -rf $(BUILD_DIR)
	rm -f coverage.out

# Install the binary
install: build
	@echo "Installing $(BINARY_NAME) to /usr/local/bin..."
	sudo cp $(BUILD_DIR)/$(BINARY_NAME) /usr/local/bin/
	sudo chmod +x /usr/local/bin/$(BINARY_NAME)
	@echo "Installation complete"

# Uninstall the binary
uninstall:
	@echo "Uninstalling $(BINARY_NAME)..."
	sudo rm -f /usr/local/bin/$(BINARY_NAME)
	@echo "Uninstallation complete"

# Run the application in development mode
dev: build
	@echo "Running in development mode..."
	./$(BUILD_DIR)/$(BINARY_NAME) --config=dev-config.yaml

# Initialize configuration
config:
	@echo "Generating default configuration..."
	./$(BUILD_DIR)/$(BINARY_NAME) config init

# Run a quick security scan
scan: build
	@echo "Running security scan..."
	./$(BUILD_DIR)/$(BINARY_NAME) scan -f text

# Create release packages
release: build-all
	@echo "Creating release packages..."
	@mkdir -p $(BUILD_DIR)/packages
	cd $(BUILD_DIR) && tar -czf packages/$(BINARY_NAME)-linux-amd64.tar.gz $(BINARY_NAME)-linux-amd64
	cd $(BUILD_DIR) && tar -czf packages/$(BINARY_NAME)-linux-arm64.tar.gz $(BINARY_NAME)-linux-arm64
	cd $(BUILD_DIR) && tar -czf packages/$(BINARY_NAME)-darwin-amd64.tar.gz $(BINARY_NAME)-darwin-amd64
	cd $(BUILD_DIR) && tar -czf packages/$(BINARY_NAME)-darwin-arm64.tar.gz $(BINARY_NAME)-darwin-arm64
	cd $(BUILD_DIR) && zip packages/$(BINARY_NAME)-windows-amd64.zip $(BINARY_NAME)-windows-amd64.exe
	cd $(BUILD_DIR)/packages && sha256sum *.tar.gz *.zip > checksums.txt
	@echo "Release packages created in $(BUILD_DIR)/packages/"

# Show help
help:
	@echo "Available targets:"
	@echo "  build        Build the application"
	@echo "  build-all    Build for multiple platforms"
	@echo "  test         Run tests"
	@echo "  test-verbose Run tests with verbose output"
	@echo "  coverage     View test coverage"
	@echo "  lint         Run linter"
	@echo "  clean        Clean build artifacts"
	@echo "  install      Install binary to /usr/local/bin"
	@echo "  uninstall    Remove binary from /usr/local/bin"
	@echo "  deps         Install dependencies"
	@echo "  dev          Run in development mode"
	@echo "  config       Generate default configuration"
	@echo "  scan         Run a quick security scan"
	@echo "  release      Create release packages"
	@echo "  help         Show this help message"
