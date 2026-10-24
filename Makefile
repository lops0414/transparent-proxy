BIN := transparent-proxy
SRC := transparent-proxy.go

.PHONY: build vet fmt e2e install clean

build:
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o $(BIN) $(SRC)

vet:
	go vet $(SRC)

fmt:
	gofmt -w $(SRC)

# 真机验收：需要 root，会临时接管 iptables（会先停掉生产服务，结束后恢复）
e2e: build
	sudo bash tests/real-e2e.sh

install: build
	sudo bash install.sh

clean:
	rm -f $(BIN)
