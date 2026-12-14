GO ?= go

.PHONY: test test-race test-secret vet check clean

test:
	$(GO) test -count=1 ./...

test-race:
	$(GO) test -race -count=1 ./...

test-secret:
	GOEXPERIMENT=runtimesecret $(GO) test -race -count=1 ./memsec ./syslock

vet:
	$(GO) vet ./...

check: vet test-race test-secret
	GOOS=darwin GOARCH=arm64 CGO_ENABLED=0 $(GO) build ./...

clean:
	rm -f *.test *.out coverage.txt
