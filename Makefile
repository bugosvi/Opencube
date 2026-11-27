.PHONY: ui build test clean

ui:
	cd ui && npm install && npm run build

build: ui
	mkdir -p bin
	go build -o bin/opencube-hub ./cmd/opencube-hub
	go build -o bin/opencube-agent ./cmd/opencube-agent
	go build -o bin/opencube ./cmd/opencube

test:
	go test -race -v ./...
	cd ui && npm run typecheck

clean:
	rm -rf bin *.db* opencube-gitops-repos
