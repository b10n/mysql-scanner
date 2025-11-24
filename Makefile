APP=mysqlscanner

all: build

build:
	go mod download
	go build -o $(APP) .

run:
	go run . --host=127.0.0.1 --port=3306

clean:
	rm -f $(APP)

format:
	gofmt -s -w .

lint:
	golangci-lint run ./...

test:
	go test -v ./...

.PHONY: all build run clean format lint test
