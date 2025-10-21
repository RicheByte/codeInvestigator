#  Codebase Security Analyzer

A comprehensive AI-powered security analysis tool that scans codebases for vulnerabilities using machine learning and heuristic pattern matching. Designed for developers, security researchers, and DevSecOps pipelines.

##  Features

- **AI-Powered Detection**: Uses CodeBERT model fine-tuned for insecure code detection
- **Heuristic Pattern Matching**: 50+ vulnerability patterns across multiple languages
- **Multi-Format Reports**: JSON, Markdown, and SARIF outputs for CI/CD integration
- **Adaptive Scanning**: Fast, Balanced, and Deep scanning modes
- **Parallel Processing**: Multi-threaded analysis for large codebases
- **ExploitDB Optimized**: Specialized for security research repositories

## Supported Languages

- **Python** (.py)
- **JavaScript/TypeScript** (.js, .ts, .jsx, .tsx)
- **Java** (.java)
- **C/C++** (.c, .cpp, .h, .hpp)
- **C#** (.cs)
- **PHP** (.php)
- **Ruby** (.rb)
- **Go** (.go)
- **Rust** (.rs)
- **Web Templates** (.html, .xml, .json, .yaml)
- **Scripts** (.sh, .bash, .ps1, .bat)
- **And many more...**

## Detected Vulnerability Types

| Category | Examples |
|----------|----------|
| **Command Injection** | `os.system()`, `subprocess.Popen()`, `exec()` |
| **SQL Injection** | `cursor.execute()`, `mysql.connector.connect()` |
| **XSS Vulnerabilities** | `innerHTML`, `document.write()`, `Response.Write()` |
| **Code Execution** | `eval()`, `Function()`, `setTimeout()` |
| **Deserialization Attacks** | `pickle.load()`, `unserialize()`, `ObjectInputStream` |
| **File Inclusion** | `include()`, `require()`, path traversal |
| **SSRF & Network** | `urllib.request.urlopen()`, TLS validation bypass |
| **Hardcoded Secrets** | Passwords, API keys, tokens in code |
| **Weak Cryptography** | `md5()`, `sha1()`, weak encryption algorithms |

## Quick Start

### Installation

1. **Clone the repository**:
```bash
git clone https://github.com/RicheByte/codeInvestigator.git
cd codeInvestigator
```

2. **Create virtual environment**:
```bash
python -m venv .venv

# Windows
.venv\Scripts\activate

# Linux/Mac
source .venv/bin/activate
```

3. **Install dependencies**:
```bash
pip install -r requirements.txt
```

### Basic Usage

```bash
# Analyze a codebase
python security_analyzer.py /path/to/codebase

# Analyze with custom output and deep scan
python security_analyzer.py /path/to/codebase --output report.json --mode deep

# Analyze exploitdb specifically
python security_analyzer.py <File-name> --output exploitdb_report.json
```

##  Command Line Options

| Option | Description | Default |
|--------|-------------|---------|
| `folder_path` | Path to codebase to analyze | (required) |
| `--output, -o` | Output file name | `security_report.json` |
| `--mode, -m` | Scanning mode: `fast`, `balanced`, `deep` | `balanced` |
| `--no-parallel` | Disable parallel processing | `False` |

### Scanning Modes

- **`fast`**: Higher confidence threshold (0.75), faster analysis
- **`balanced`**: Balanced threshold (0.65), good for most use cases  
- **`deep`**: Lower threshold (0.6), most comprehensive analysis

##  Output Reports

The tool generates multiple report formats:

### 1. JSON Report (`security_report.json`)
Complete analysis results with detailed findings per file.

```json
{
  "analysis_timestamp": "2024-01-15 10:30:00",
  "total_files_analyzed": 4501,
  "secure_files": 4200,
  "insecure_files": 301,
  "security_score": 93.2,
  "detailed_results": [...]
}
```

### 2. Markdown Report (`security_report.md`)
Developer-friendly summary for GitHub PRs and code reviews.

### 3. SARIF Report (`security_report.sarif`)
CI/CD integration format for GitHub Advanced Security and Azure DevOps.


##  Advanced Usage

### Integration with CI/CD

```yaml
# GitHub Actions Example
- name: Security Scan
  run: |
    python security_analyzer.py ./src --output security_report.json --mode fast
- name: Upload SARIF
  uses: github/codeql-action/upload-sarif@v2
  with:
    sarif_file: security_report.sarif
```

### Python API Usage

```python
from security_analyzer import CodebaseSecurityAnalyzer

# Initialize analyzer
analyzer = CodebaseSecurityAnalyzer()
analyzer.set_mode("deep")

# Analyze codebase
results = analyzer.analyze_codebase(
    folder_path="./src",
    output_file="custom_report.json",
    parallel=True
)

# Access individual file results
for file_result in results['detailed_results']:
    if not file_result['is_secure']:
        print(f"Insecure: {file_result['file_path']}")
```

##  Use Cases

### 1. **Security Research**
- Analyze exploit databases like ExploitDB
- Research vulnerability patterns across languages
- Benchmark security of different codebases

### 2. **DevSecOps Pipeline**
- Pre-commit security checks
- CI/CD pipeline integration
- Security gate enforcement

### 3. **Code Review Assistance**
- Automated security findings
- Vulnerability context for reviewers
- Risk-prioritized code review

### 4. **Educational Purposes**
- Learn about common security vulnerabilities
- Understand secure coding practices
- Security awareness training

##  Performance

| Codebase Size | Analysis Time | Mode | Files Processed |
|---------------|---------------|------|-----------------|
| Small (100 files) | ~30 seconds | Fast | ~100 |
| Medium (1,000 files) | ~5 minutes | Balanced | ~1,000 |
| Large (10,000 files) | ~45 minutes | Deep | ~10,000 |
| ExploitDB (4,500 files) | ~20 minutes | Balanced | ~4,500 |

##  Troubleshooting

### Common Issues

1. **"Already borrowed" error**
   ```bash
   # Use sequential processing
   python security_analyzer.py ./src --no-parallel
   ```

2. **Out of Memory**
   ```bash
   # Use fast mode and disable parallel processing
   python security_analyzer.py ./src --mode fast --no-parallel
   ```

3. **Model download issues**
   ```bash
   # Check internet connection and try again
   # Model will be cached for future use
   ```

### System Requirements

- **RAM**: 4GB+ (8GB recommended for large codebases)
- **Storage**: 2GB+ for model and dependencies
- **Python**: 3.8+
- **OS**: Windows, Linux, macOS

##  Contributing

We welcome contributions! 

### Development Setup

1. Fork the repository
2. Create a feature branch
3. Install development dependencies:
   ```bash
   pip install -r requirements-dev.txt
   ```
4. Make your changes and test
5. Submit a pull request



##  Acknowledgments

- **Hugging Face** for the Transformers library
- **Microsoft** for CodeBERT model
- **ExploitDB** for vulnerability research data
- **Open source community** for patterns and best practices



---

**Secure Your Code. Automate Your Security.**

*Built with ❤️ for the security community*