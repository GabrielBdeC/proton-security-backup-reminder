APP=proton-security-backup-reminder

.PHONY: test build clean

test:
	go test ./...

build:
	go build -trimpath -ldflags="-s -w" -o $(APP) .

clean:
	rm -f $(APP) *.zip
