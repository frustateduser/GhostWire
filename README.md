# GhostWire
GhostWire is an agentless security tool designed to prevent data exfiltration at the kernel level. Unlike traditional firewalls that sit at the network edge, GhostWire sits on the host OS, inspecting traffic from containerized workloads (Docker/Kubernetes) before it leaves the machine. It identifies and block sensitive data patterns (e.g., API Keys, PII) in outbound HTTP traffic without modifying the application code.


## Installation 

1. Install these dependencies essential for the project.

```
sudo apt install -y build-essential clang llvm libelf-dev libbpf-dev zlib1g-dev net-tools wget git make golang-go
```

2. Installing linux-tools-generic (for bpftool)
```
sudo apt install -y linux-tools-$(uname -r) linux-tools-generic
```

3. Install docker for containerized testing
```bash
echo "4. Installing Docker for container testing..."
sudo apt install -y docker.io
sudo systemctl start docker
sudo systemctl enable docker

# Add current user to the docker group to run docker without sudo
sudo usermod -aG docker ${USER}
```

4. Verify installations
```bash
clang --version
go version
bpftool
docker run hello-world # should run without sudo
```

5. Build and Run
```bash
go generate
go build
sudo ./ghostwire
```