# 🧪 shelidate

**Shellcode Integration Testing Harness**

`shelidate` is a lightweight tool designed to verify shellcode payload callbacks. It provides a reliable way to confirm that your payloads execute properly without the overhead of a full Command and Control (C2) framework.

---

## ✨ Features

- **Standalone Mode**: Confirm payload callbacks instantly.
- **Integrated Testing**: Easily plug into CI/CD pipelines to ensure payload stability.
- **Customizable Actions**: Execute specific commands automatically upon successful callback.
- **Flexible Networking**: Configure listener addresses and timeouts to match your environment.

---

## 🏗️ Architecture

```mermaid
sequenceDiagram
    participant Target as Target Process
    participant Shellcode as shelidate Shellcode
    participant Server as shelidate Server
    
    Note over Target: Run Shellcode
    Shellcode->>Server: Connect (TCP)
    Shellcode->>Server: Send Unique Nonce (Binary)
    Server-->>Server: Match Nonce
    Server->>User/Log: "test shellcode checked in"
    alt Command Provided
        Server->>Target: Execute Command
    end
```

---

## 🚀 Usage

### Command Line Options

```bash
Usage of shelidate:
  -address string
        Shellcode listener address (default "127.0.0.1:1337")
  -command string
        Command to execute while listening, use {{.Shellcode}} to substitute the shellcode file
  -timeout string
        Timeout duration (only used if command is specified) (default "30s")
```

### Examples

**1. Basic Listener**
Generate shellcode that calls back to local listener and wait indefinitely:
```bash
shelidate
```

**2. Automated Execution**
Generate shellcode and automatically run a runner tool with the generated payload:
```bash
shelidate -command 'shellcode_runner.exe {{.Shellcode}}'
```

---

## 🛠️ Setup

### Building the Tool
`shelidate` requires **Go 1.22+**.

```bash
go build -o shelidate ./cmd/...
```

### Rebuilding Shellcode (Windows)
To rebuild the shellcode (`shelidate.bin`), you need [MinGW-w64](https://www.mingw-w64.org/) installed with `gcc` and `objcopy` available in your PATH.

1. **Compile the entry point**:
   ```bash
   gcc shellcode/main.c -o shelidate.exe --entry=entry -nostdlib -ffunction-sections -fno-asynchronous-unwind-tables -fno-ident '-Wl,--strip-all,--no-seh,-Tshellcode/main.S'
   ```

2. **Extract binary shellcode**:
   ```bash
   objcopy -O binary --only-section=.text shelidate.exe shelidate.bin
   ```

---

## 📄 License

This project is licensed under the Apache License 2.0. See the [LICENSE](LICENSE) file for details.

## 🤝 Contributing

Contributions are welcome! Please see [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines.
