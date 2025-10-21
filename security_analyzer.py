import os
import torch
import numpy as np
from transformers import AutoTokenizer, AutoModelForSequenceClassification
from pathlib import Path
import json
from typing import List, Dict, Tuple
import time
import logging
from collections import defaultdict
import re
from concurrent.futures import ThreadPoolExecutor, as_completed
from tqdm import tqdm
import argparse
import sys

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler("security_analyzer.log"),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger("CodebaseAnalyzer")

class CodebaseSecurityAnalyzer:
    def __init__(self, model_name='mrm8488/codebert-base-finetuned-detect-insecure-code', confidence_threshold=0.65):
        logger.info("Loading security analysis model...")
        self.tokenizer = AutoTokenizer.from_pretrained(model_name)
        self.model = AutoModelForSequenceClassification.from_pretrained(model_name)
        self.model.eval()
        
        # Move model to appropriate device
        self.device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
        self.model = self.model.to(self.device)
        
        # Try to optimize model with torch.compile if available
        if hasattr(torch, 'compile') and torch.cuda.is_available():
            try:
                self.model = torch.compile(self.model)
                logger.info("Model optimized with torch.compile")
            except Exception as e:
                logger.warning(f"torch.compile not available: {e}")
        
        logger.info(f"Model loaded on {self.device}")
        
        # Extended code extensions for better coverage
        self.code_extensions = {
            '.py', '.java', '.js', '.jsx', '.ts', '.tsx', '.cpp', '.c', '.h', '.hpp',
            '.cs', '.php', '.rb', '.go', '.rs', '.swift', '.kt', '.scala', '.m', '.mm',
            '.r', '.pl', '.pm', '.tcl', '.lua', '.sql', '.html', '.htm', '.xml', '.json',
            '.yaml', '.yml', '.md', '.sh', '.bash', '.ps1', '.bat', '.cmd', '.psm1',
            '.vbs', '.asp', '.aspx', '.jsp', '.erb', '.twig', '.smarty', '.tpl', '.mustache'
        }
        
        # Extended vulnerability patterns with comprehensive coverage
        self.vulnerability_patterns = {
            # Command Injection
            r'os\.system\s*\(': ('Command Injection', 1.0),
            r'subprocess\.(?:Popen|call|run)\s*\(': ('Command Injection', 0.95),
            r'exec\(\$': ('Command Injection (PHP)', 0.9),
            r'system\s*\(': ('Command Injection', 0.9),
            r'popen\s*\(': ('Command Injection', 0.85),
            r'\.Start\s*\(': ('Command Injection (.NET)', 0.8),
            
            # Code Execution
            r'eval\s*\(': ('Arbitrary Code Execution', 1.0),
            r'exec\s*\(': ('Arbitrary Code Execution', 0.95),
            r'Function\s*\(': ('Arbitrary Code Execution (JS)', 0.9),
            r'setTimeout\s*\([^)]*\)': ('Arbitrary Code Execution (JS)', 0.8),
            r'setInterval\s*\([^)]*\)': ('Arbitrary Code Execution (JS)', 0.8),
            
            # Deserialization
            r'pickle\.load\s*\(': ('Insecure Deserialization', 0.9),
            r'shelve\.open\s*\(': ('Insecure Deserialization', 0.8),
            r'unserialize\s*\(': ('PHP Deserialization Attack', 0.9),
            r'ObjectInputStream': ('Insecure Deserialization (Java)', 0.85),
            r'BinaryFormatter': ('Insecure Deserialization (.NET)', 0.85),
            
            # SQL Injection
            r'mysql\.connector\.connect\s*\(': ('SQL Injection', 0.8),
            r'psycopg2\.connect\s*\(': ('SQL Injection', 0.8),
            r'cursor\.execute\s*\([^)]*%[^)]*\)': ('SQL Injection', 0.9),
            r'execute\(\$': ('SQL Injection (PHP)', 0.9),
            r'query\(\$': ('SQL Injection (PHP)', 0.9),
            r'Statement\.execute': ('SQL Injection (Java)', 0.85),
            r'SqlCommand\.Execute': ('SQL Injection (.NET)', 0.85),
            r'\.raw\([^)]*\)': ('SQL Injection (SQL)', 0.8),
            
            # XSS and Web Vulnerabilities
            r'\.innerHTML\s*=': ('XSS Vulnerability', 0.8),
            r'document\.write\s*\(': ('DOM-based XSS', 0.85),
            r'innerHTML\s*=': ('XSS Vulnerability', 0.8),
            r'outerHTML\s*=': ('XSS Vulnerability', 0.8),
            r'Response\.Write\s*\(': ('XSS Vulnerability (.NET)', 0.8),
            r'echo\s*\$\w+': ('XSS Vulnerability (PHP)', 0.75),
            r'print\s*\$\w+': ('XSS Vulnerability (PHP)', 0.75),
            
            # File Inclusion
            r'include\s*\(\$': ('File Inclusion (PHP)', 0.8),
            r'require\s*\(\$': ('File Inclusion (PHP)', 0.8),
            r'include_once\s*\(\$': ('File Inclusion (PHP)', 0.8),
            r'require_once\s*\(\$': ('File Inclusion (PHP)', 0.8),
            
            # Path Traversal
            r'open\s*\([^)]*\.\./': ('Path Traversal', 0.7),
            r'File\.ReadAllText\s*\([^)]*\.\.': ('Path Traversal (.NET)', 0.7),
            r'new FileInputStream\s*\([^)]*\.\.': ('Path Traversal (Java)', 0.7),
            
            # Network Security
            r'urllib\.request\.urlopen\s*\(': ('SSRF', 0.85),
            r'requests\.(?:get|post|put|delete)\s*\([^)]*verify\s*=\s*False[^)]*\)': ('TLS Validation Bypass', 0.7),
            r'HttpClient\s*\([^)]*': ('SSRF Potential', 0.6),
            r'WebClient\s*\([^)]*': ('SSRF Potential', 0.6),
            
            # File Operations
            r'open\s*\([^)]*mode\s*=\s*["\']w["\'][^)]*\)': ('Insecure File Write', 0.65),
            r'fwrite\s*\(\$': ('Insecure File Write (PHP)', 0.7),
            r'File\.WriteAllText': ('Insecure File Write (.NET)', 0.7),
            r'FileOutputStream': ('Insecure File Write (Java)', 0.7),
            
            # Injection Attacks
            r'xml\.etree\.ElementTree\.parse\s*\(': ('XML Injection', 0.7),
            r'xml\.dom\.minidom\.parse\s*\(': ('XML Injection', 0.7),
            r'SimpleXMLElement': ('XML Injection (PHP)', 0.7),
            r'yaml\.load\s*\(': ('YAML Injection', 0.85),
            r'JSON\.parse\s*\([^)]*\)': ('JSON Injection', 0.6),
            
            # Regex
            r're\.compile\s*\([^)]*re\.VERBOSE[^)]*\)': ('Regex Injection', 0.75),
            
            # Crypto Issues
            r'md5\s*\(': ('Weak Hash Function', 0.6),
            r'sha1\s*\(': ('Weak Hash Function', 0.6),
            r'DES\s*\.new': ('Weak Encryption', 0.7),
            r'RC4\s*\.new': ('Weak Encryption', 0.8),
            
            # Authentication
            r'password\s*=\s*["\'][^"\']*["\']': ('Hardcoded Password', 0.9),
            r'api_key\s*=\s*["\'][^"\']*["\']': ('Hardcoded API Key', 0.9),
            r'token\s*=\s*["\'][^"\']*["\']': ('Hardcoded Token', 0.9),
        }
        
        # Confidence threshold with dynamic adjustment capability
        self.confidence_threshold = confidence_threshold
        self.min_confidence = 0.5
        self.max_confidence = 0.85
        
        # Adaptive scanning modes
        self.scan_modes = {
            "fast": {"confidence_threshold": 0.75, "max_confidence": 0.9},
            "balanced": {"confidence_threshold": 0.65, "max_confidence": 0.85},
            "deep": {"confidence_threshold": 0.6, "max_confidence": 0.95}
        }
        self.current_mode = "balanced"
    
    def set_mode(self, mode: str):
        """Set adaptive scanning mode"""
        if mode in self.scan_modes:
            config = self.scan_modes[mode]
            self.confidence_threshold = config["confidence_threshold"]
            self.max_confidence = config["max_confidence"]
            self.current_mode = mode
            logger.info(f"Scan mode set to '{mode}': threshold={self.confidence_threshold}")
        else:
            logger.warning(f"Unknown mode '{mode}'. Using 'balanced' mode.")
    
    def get_code_files(self, folder_path: str) -> List[Path]:
        """Optimized recursive file scanning with size check"""
        folder = Path(folder_path)
        if not folder.is_dir():
            logger.error(f"Invalid directory: {folder_path}")
            return []
        
        code_files = []
        all_files_count = 0
        
        for path in folder.rglob('*'):
            all_files_count += 1
            if path.is_file() and path.suffix in self.code_extensions:
                # Skip files larger than 10MB
                if path.stat().st_size > 10_000_000:
                    logger.warning(f"Skipping large file: {path} ({path.stat().st_size/1e6:.1f}MB)")
                    continue
                code_files.append(path)
        
        logger.info(f"Scanned {all_files_count} total files, found {len(code_files)} code files in {folder_path}")
        return code_files
    
    def _calculate_entropy(self, text: str) -> float:
        """Calculate Shannon entropy of code text"""
        if not text:
            return 0.0
        
        # Calculate frequency of each character
        freq = {}
        for char in text:
            freq[char] = freq.get(char, 0) + 1
        
        # Calculate entropy
        entropy = 0.0
        for count in freq.values():
            p = count / len(text)
            entropy -= p * np.log2(p)
        
        return entropy
    
    def _dynamic_threshold(self, chunk: str) -> float:
        """Calculate confidence threshold based on code complexity"""
        entropy = self._calculate_entropy(chunk)
        external_calls = len(re.findall(r'\w+\.', chunk))
        magic_numbers = len(re.findall(r'\b\d{3,}\b', chunk))
        
        # Base threshold with adjustments
        threshold = self.confidence_threshold
        
        # Adjust based on complexity
        if entropy > 3.5:  # High entropy code (cryptography, obfuscated)
            threshold += 0.05
        if external_calls > 5:  # High external dependency
            threshold += 0.03
        if magic_numbers > 2:  # Hardcoded values
            threshold += 0.02
        
        return max(self.min_confidence, min(self.max_confidence, threshold))
    
    def _heuristic_scan(self, code: str) -> List[Dict]:
        """Scan for known vulnerability patterns"""
        findings = []
        
        for pattern, (description, severity) in self.vulnerability_patterns.items():
            matches = re.finditer(pattern, code, re.IGNORECASE)
            for match in matches:
                # Get context around match (3 lines before/after)
                lines = code.split('\n')
                line_number = 1
                for i, line in enumerate(lines):
                    if match.start() <= sum(len(l) + 1 for l in lines[:i+1]):
                        line_number = i + 1
                        break
                
                context_start = max(0, line_number - 4)  # -1 for 0-index, -3 for context
                context_end = min(len(lines), line_number + 2)  # +1 for current line, +1 for after
                
                findings.append({
                    'pattern': pattern,
                    'description': description,
                    'severity': severity,
                    'confidence': 1.0,  # Rule-based = 100% confidence
                    'line_number': line_number,
                    'context': '\n'.join(lines[context_start:context_end]),
                    'code_snippet': match.group(0)
                })
        
        return findings
    
    def _smart_chunk(self, code: str, file_path: Path) -> List[str]:
        """Intelligent chunking that preserves function/context boundaries"""
        if not code.strip():
            return []
        
        # For Python files, use AST to get function boundaries
        if file_path.suffix == '.py':
            try:
                import ast
                tree = ast.parse(code)
                chunks = []
                
                for node in ast.walk(tree):
                    if isinstance(node, ast.FunctionDef) or isinstance(node, ast.ClassDef):
                        # Get source code for the function/class
                        start_line = node.lineno - 1
                        end_line = getattr(node, 'end_lineno', start_line + 1)
                        func_code = '\n'.join(code.split('\n')[start_line:end_line])
                        
                        # Add context lines before and after
                        context_before = max(0, start_line - 3)
                        context_after = min(len(code.split('\n')), end_line + 3)
                        context = '\n'.join(code.split('\n')[context_before:context_after])
                        
                        chunks.append(context)
                
                # If no functions found, fall back to line-based chunking
                if chunks:
                    return chunks
            except:
                pass  # Fallback to default chunking if AST fails
        
        # For JavaScript/TypeScript, use regex to detect function boundaries
        if file_path.suffix in ['.js', '.ts', '.jsx', '.tsx']:
            function_pattern = r'(?:function\s+\w+\s*\(.*?\)|const\s+\w+\s*=\s*\(.*?\)\s*=>)'
            functions = list(re.finditer(function_pattern, code))
            
            if functions:
                chunks = []
                last_end = 0
                
                for func in functions:
                    # Add context before function
                    context_start = max(0, func.start() - 100)
                    context_end = min(len(code), func.end() + 200)
                    chunks.append(code[context_start:context_end])
                
                return chunks
        
        # Fallback to optimized line-based chunking for other languages
        lines = code.split('\n')
        chunks = []
        current_chunk = []
        current_length = 0
        max_chunk_size = 510
        
        for line in lines:
            line_tokens = self.tokenizer.tokenize(line)
            line_length = len(line_tokens)
            
            # Handle extremely long lines
            if line_length > max_chunk_size:
                # Split long line into multiple chunks
                for i in range(0, line_length, max_chunk_size):
                    chunks.append(' '.join(line_tokens[i:i+max_chunk_size]))
                continue
                
            if current_length + line_length > max_chunk_size and current_chunk:
                chunks.append('\n'.join(current_chunk))
                current_chunk = [line]
                current_length = line_length
            else:
                current_chunk.append(line)
                current_length += line_length
        
        if current_chunk:
            chunks.append('\n'.join(current_chunk))
        
        return [chunk for chunk in chunks if chunk.strip()]
    
    def _ml_predict(self, chunk: str) -> Tuple[int, float]:
        """Run ML prediction on a code chunk"""
        try:
            inputs = self.tokenizer(
                chunk,
                return_tensors="pt",
                truncation=True,
                padding=True,
                max_length=512
            ).to(self.device)
            
            with torch.no_grad():
                outputs = self.model(**inputs)
                logits = outputs.logits
                probabilities = torch.softmax(logits, dim=1)
                prediction = torch.argmax(probabilities, dim=1).item()
                confidence = probabilities[0][prediction].item()
            
            return prediction, confidence
        except Exception as e:
            logger.error(f"ML prediction error: {str(e)}")
            return 0, 0.0
    
    def _analyze_file_wrapper(self, file_path: Path) -> Dict:
        """Wrapper for parallel execution that catches top-level exceptions"""
        try:
            result = self.analyze_single_file(file_path)
            # Clear GPU cache periodically to avoid OOM
            if torch.cuda.is_available():
                torch.cuda.empty_cache()
            return result
        except Exception as e:
            logger.exception(f"Critical error in file analysis: {file_path}")
            return {
                'file_path': str(file_path),
                'error': f"Critical processing error: {str(e)}",
                'is_secure': None
            }
    
    def analyze_single_file(self, file_path: Path) -> Dict:
        """Enhanced single file analysis with hybrid intelligence"""
        result = {
            'file_path': str(file_path),
            'is_secure': None,
            'overall_confidence': 0.0,
            'chunks_analyzed': 0,
            'insecure_chunks': 0,
            'total_risk_score': 0.0,
            'chunk_details': [],
            'file_size': 0,
            'vulnerability_summary': {}
        }
        
        try:
            # Check file existence and size
            if not file_path.exists():
                result['error'] = "File does not exist"
                return result
                
            file_size = file_path.stat().st_size
            if file_size == 0:
                result['is_secure'] = True
                result['file_size'] = 0
                return result
                
            result['file_size'] = file_size
            
            # Read file with safe encoding
            with open(file_path, 'r', encoding='utf-8', errors='replace') as f:
                content = f.read()
            
            # Skip empty files
            if not content.strip():
                result['is_secure'] = True
                return result
                
            # Process chunks with smart chunking
            chunks = self._smart_chunk(content, file_path)
            result['chunks_analyzed'] = len(chunks)
            
            # Analyze each chunk
            for i, chunk in enumerate(chunks):
                if not chunk.strip():
                    continue
                    
                # Get heuristic findings first (fast)
                heuristics = self._heuristic_scan(chunk)
                
                # Dynamic confidence threshold
                current_threshold = self._dynamic_threshold(chunk)
                
                # If heuristics found critical issues, skip ML
                if heuristics:
                    # Process heuristic findings
                    critical_findings = [h for h in heuristics if h['severity'] >= 0.8]
                    medium_findings = [h for h in heuristics if 0.5 <= h['severity'] < 0.8]
                    
                    result['insecure_chunks'] += 1
                    result['chunk_details'].append({
                        'chunk_number': i + 1,
                        'verdict': 'insecure',
                        'heuristics': heuristics,
                        'critical_findings': len(critical_findings),
                        'medium_findings': len(medium_findings),
                        'confidence': 1.0,
                        'threshold_used': current_threshold
                    })
                    
                    # Accumulate risk score
                    for finding in heuristics:
                        result['total_risk_score'] += finding['severity'] * 10
                else:
                    # Run ML prediction if no heuristics triggered
                    prediction, confidence = self._ml_predict(chunk)
                    
                    # Apply dynamic threshold
                    if confidence < current_threshold:
                        chunk_result = {
                            'chunk_number': i + 1,
                            'verdict': 'uncertain',
                            'ml_confidence': confidence,
                            'threshold': current_threshold,
                            'confidence': confidence
                        }
                    else:
                        is_secure = prediction == 0
                        if not is_secure:
                            result['insecure_chunks'] += 1
                            # Add some risk for ML-detected issues
                            result['total_risk_score'] += 2.0
                        
                        chunk_result = {
                            'chunk_number': i + 1,
                            'verdict': 'insecure' if not is_secure else 'secure',
                            'ml_prediction': prediction,
                            'ml_confidence': confidence,
                            'threshold': current_threshold,
                            'confidence': confidence,
                            'is_secure': is_secure
                        }
                    
                    result['chunk_details'].append(chunk_result)
            
            # Calculate final results
            secure_chunks = [c for c in result['chunk_details'] 
                            if c.get('is_secure') or c.get('verdict') == 'secure']
            
            if secure_chunks:
                result['overall_confidence'] = sum(c['confidence'] for c in secure_chunks) / len(secure_chunks)
            else:
                result['overall_confidence'] = 0.0
            
            # Final security determination
            result['is_secure'] = result['insecure_chunks'] == 0
            
            # Calculate normalized risk score (0-100)
            max_possible_risk = result['chunks_analyzed'] * 10  # 10 is max per chunk
            result['risk_score'] = min(100, (result['total_risk_score'] / max(max_possible_risk, 1)) * 100)
            
        except Exception as e:
            result['error'] = f"File processing error: {str(e)}"
            logger.exception(f"Error processing {file_path}: {str(e)}")
        
        return result
    
    def analyze_codebase(self, folder_path: str, output_file: str = None, parallel=True) -> Dict:
        """Optimized codebase analysis with parallel processing"""
        logger.info(f"Starting codebase analysis: {folder_path}")
        start_time = time.time()
        
        # Validate input directory
        if not Path(folder_path).is_dir():
            logger.error(f"Invalid directory: {folder_path}")
            return {"error": "Invalid directory path"}
        
        # Get and validate files
        code_files = self.get_code_files(folder_path)
        if not code_files:
            logger.warning("No code files found for analysis")
            return {"error": "No valid code files found"}
        
        # Process files with progress tracking
        results = []
        
        if parallel:
            # Use parallel processing
            with ThreadPoolExecutor(max_workers=min(os.cpu_count() * 2, 8)) as executor:
                futures = [executor.submit(self._analyze_file_wrapper, f) for f in code_files]
                for future in tqdm(as_completed(futures), total=len(code_files), desc="Analyzing files"):
                    results.append(future.result())
        else:
            # Fallback to sequential processing
            for file_path in tqdm(code_files, desc="Analyzing files"):
                try:
                    results.append(self.analyze_single_file(file_path))
                    # Clear GPU cache after each file in sequential mode
                    if torch.cuda.is_available():
                        torch.cuda.empty_cache()
                except Exception as e:
                    logger.error(f"Error processing {file_path}: {str(e)}")
                    results.append({
                        'file_path': str(file_path),
                        'error': f"Processing error: {str(e)}",
                        'is_secure': None
                    })
        
        # Generate comprehensive summary
        summary = self._generate_summary(results, time.time() - start_time)
        
        # Enhanced terminal output
        self._print_devsecops_summary(summary)
        
        # Save results
        if output_file:
            try:
                output_path = Path(output_file)
                output_path.parent.mkdir(parents=True, exist_ok=True)
                with open(output_path, 'w') as f:
                    json.dump(summary, f, indent=2)
                logger.info(f"Analysis results saved to {output_file}")
                
                # Generate additional CI/CD friendly formats
                self._generate_ci_outputs(summary, output_path)
            except Exception as e:
                logger.error(f"Failed to save results: {str(e)}")
        
        return summary

    def _generate_ci_outputs(self, summary: Dict, output_path: Path):
        """Generate CI/CD friendly output formats"""
        try:
            # Markdown report for GitHub
            md_report = self._generate_markdown_report(summary)
            with open(output_path.with_suffix('.md'), 'w') as f:
                f.write(md_report)
            
            # SARIF report for GitHub Advanced Security
            sarif_report = self._generate_sarif_report(summary)
            with open(output_path.with_suffix('.sarif'), 'w') as f:
                json.dump(sarif_report, f, indent=2)
            
            logger.info(f"Generated CI/CD reports: {output_path.with_suffix('.md')} and {output_path.with_suffix('.sarif')}")
        except Exception as e:
            logger.error(f"Failed to generate CI/CD outputs: {str(e)}")
    
    def _generate_markdown_report(self, summary: Dict) -> str:
        """Generate Markdown report for GitHub PRs"""
        md = f"""
# Security Analysis Report

**Generated:** {summary['analysis_timestamp']}
**Duration:** {summary['analysis_duration_seconds']} seconds
**Total Files:** {summary['total_files_analyzed']}
**Security Score:** {summary['security_score']}%

## Risk Summary
| Category | Count |
|----------|-------|
| Secure Files | {summary['secure_files']} |
| Insecure Files | {summary['insecure_files']} |
| Files with Errors | {summary['files_with_errors']} |

## Top 5 Riskiest Files
| File | Risk Score | Insecure Chunks | Size |
|------|------------|-----------------|------|
"""
        
        # Get top risky files (insecure or high risk score)
        risky_files = [
            r for r in summary['detailed_results'] 
            if r.get('is_secure') is False or (r.get('risk_score', 0) > 30)
        ]
        
        for r in sorted(risky_files, key=lambda x: x.get('risk_score', 0), reverse=True)[:5]:
            md += f"| `{r['file_path']}` | {r['risk_score']:.1f} | {r['insecure_chunks']}/{r['chunks_analyzed']} | {r['file_size']/1024:.1f} KB |\n"
        
        md += "\n## Detailed Findings\n"
        md += "See JSON report for complete details.\n"
        
        return md

    def _generate_sarif_report(self, summary: Dict) -> Dict:
        """Generate SARIF 2.1.0 compliant report for CI/CD integration"""
        sarif = {
            "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "CodebaseSecurityAnalyzer",
                            "version": "1.0",
                            "rules": [
                                {
                                    "id": f"VULN-{i}",
                                    "name": desc,
                                    "shortDescription": {"text": desc},
                                    "defaultConfiguration": {"level": "error"}
                                }
                                for i, desc in enumerate([
                                    "Command Injection", 
                                    "Arbitrary Code Execution",
                                    "Insecure Deserialization",
                                    "SQL Injection",
                                    "XML Injection",
                                    "YAML Injection",
                                    "Regex Injection",
                                    "SSRF",
                                    "TLS Validation Bypass",
                                    "Insecure File Write",
                                    "XSS Vulnerability",
                                    "DOM-based XSS",
                                    "PHP Deserialization Attack",
                                    "File Inclusion",
                                    "Path Traversal",
                                    "Weak Hash Function",
                                    "Hardcoded Credentials"
                                ])
                            ]
                        }
                    },
                    "results": []
                }
            ]
        }
        
        # Add results for each finding
        for file_result in summary['detailed_results']:
            if file_result.get('is_secure') is False:
                for chunk in file_result.get('chunk_details', []):
                    if chunk.get('verdict') in ['insecure', 'uncertain']:
                        # Add heuristic findings
                        if 'heuristics' in chunk:
                            for finding in chunk['heuristics']:
                                sarif['runs'][0]['results'].append({
                                    "ruleId": f"VULN-{self._get_rule_id(finding['description'])}",
                                    "level": "error" if finding['severity'] >= 0.8 else "warning",
                                    "message": {
                                        "text": f"{finding['description']} - {finding['code_snippet']}"
                                    },
                                    "locations": [
                                        {
                                            "physicalLocation": {
                                                "artifactLocation": {
                                                    "uri": file_result['file_path'],
                                                    "uriBaseId": "%SRCROOT%"
                                                },
                                                "region": {
                                                    "startLine": finding['line_number'],
                                                    "startColumn": 1,
                                                    "endLine": finding['line_number'] + 1,
                                                    "endColumn": 100
                                                }
                                            }
                                        }
                                    ],
                                    "properties": {
                                        "risk_score": finding['severity'] * 100,
                                        "confidence": finding['confidence']
                                    }
                                })
        
        return sarif

    def _get_rule_id(self, description: str) -> int:
        """Map vulnerability description to SARIF rule ID"""
        rule_map = {
            "Command Injection": 0,
            "Arbitrary Code Execution": 1,
            "Insecure Deserialization": 2,
            "SQL Injection": 3,
            "XML Injection": 4,
            "YAML Injection": 5,
            "Regex Injection": 6,
            "SSRF": 7,
            "TLS Validation Bypass": 8,
            "Insecure File Write": 9,
            "XSS Vulnerability": 10,
            "DOM-based XSS": 11,
            "PHP Deserialization Attack": 12,
            "File Inclusion": 13,
            "Path Traversal": 14,
            "Weak Hash Function": 15,
            "Hardcoded Credentials": 16
        }
        return rule_map.get(description, 0)
    
    def _generate_summary(self, results: List[Dict], duration: float) -> Dict:
        """Generate detailed analysis summary"""
        counts = defaultdict(int)
        total_risk = 0
        total_chunks = 0
        
        for r in results:
            if r.get('error'):
                counts['files_with_errors'] += 1
            elif r.get('is_secure') is False:
                counts['insecure_files'] += 1
            else:
                counts['secure_files'] += 1
            
            total_risk += r.get('risk_score', 0)
            total_chunks += r.get('chunks_analyzed', 0)
        
        total_files = len(results)
        avg_risk = total_risk / max(total_files, 1)
        security_score = 100 - avg_risk
        
        return {
            "analysis_timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
            "analysis_duration_seconds": round(duration, 2),
            "total_files_analyzed": total_files,
            "secure_files": counts['secure_files'],
            "insecure_files": counts['insecure_files'],
            "files_with_errors": counts['files_with_errors'],
            "security_score": round(security_score, 2),
            "detailed_results": results
        }

    def _print_devsecops_summary(self, analysis_results: Dict):
        """Enhanced DevSecOps-friendly terminal output"""
        def color_text(text, color):
            colors = {
                'green': '\033[92m',
                'red': '\033[91m',
                'yellow': '\033[93m',
                'blue': '\033[94m',
                'reset': '\033[0m'
            }
            return f"{colors.get(color, '')}{text}{colors['reset']}"
        
        print("\n" + "="*80)
        print(color_text("🔒 CODEBASE SECURITY ANALYSIS SUMMARY", "blue"))
        print("="*80)
        
        print(f"📅 Analysis Time: {analysis_results['analysis_timestamp']}")
        print(f"⏱️  Duration: {analysis_results['analysis_duration_seconds']} seconds")
        print(f"📊 Total Files: {analysis_results['total_files_analyzed']}")
        
        # Highlight critical metrics
        secure_files = analysis_results['secure_files']
        insecure_files = analysis_results['insecure_files']
        error_files = analysis_results['files_with_errors']
        security_score = analysis_results['security_score']
        
        secure_color = 'green' if secure_files > 0 else 'yellow'
        insecure_color = 'red' if insecure_files > 0 else 'green'
        error_color = 'red' if error_files > 0 else 'green'
        score_color = 'green' if security_score >= 80 else 'yellow' if security_score >= 60 else 'red'
        
        print(f"✅ {color_text('Secure files:', secure_color)} {color_text(str(secure_files), secure_color)}")
        print(f"❌ {color_text('Insecure files:', insecure_color)} {color_text(str(insecure_files), insecure_color)}")
        print(f"⚠️  {color_text('Files with errors:', error_color)} {color_text(str(error_files), error_color)}")
        print(f"🛡️  {color_text('Security Score:', score_color)} {color_text(f'{security_score}%', score_color)}")
        
        # Risk assessment
        if insecure_files == 0 and error_files == 0:
            print(color_text("🎉 Excellent! No security issues found.", "green"))
        elif insecure_files < 3 and error_files == 0:
            print(color_text("👍 Good! Minimal security issues detected.", "yellow"))
        else:
            print(color_text("🚨 Attention required! Significant security issues found.", "red"))
        
        print("="*80)


def main():
    """Main CLI entry point"""
    parser = argparse.ArgumentParser(description='Codebase Security Analyzer')
    parser.add_argument('folder_path', help='Path to the codebase to analyze')
    parser.add_argument('--output', '-o', default='security_report.json', 
                       help='Output file name (default: security_report.json)')
    parser.add_argument('--mode', '-m', choices=['fast', 'balanced', 'deep'], 
                       default='balanced', help='Scanning mode (default: balanced)')
    parser.add_argument('--no-parallel', action='store_true', 
                       help='Disable parallel processing')
    
    args = parser.parse_args()
    
    # Validate folder exists
    if not Path(args.folder_path).exists():
        print(f"Error: Directory '{args.folder_path}' does not exist!")
        sys.exit(1)
    
    print(f"🔍 Starting security analysis of: {args.folder_path}")
    print(f"📁 Output: {args.output}")
    print(f"⚡ Mode: {args.mode}")
    print(f"🔀 Parallel: {not args.no_parallel}")
    print("-" * 50)
    
    # Initialize and configure analyzer
    analyzer = CodebaseSecurityAnalyzer()
    analyzer.set_mode(args.mode)
    
    # Run analysis
    try:
        results = analyzer.analyze_codebase(
            folder_path=args.folder_path,
            output_file=args.output,
            parallel=not args.no_parallel
        )
        
        if 'error' in results:
            print(f"❌ Analysis failed: {results['error']}")
            sys.exit(1)
            
        print(f"✅ Analysis completed successfully!")
        return results
        
    except Exception as e:
        print(f"❌ Unexpected error: {str(e)}")
        logger.exception("Analysis failed with unexpected error")
        sys.exit(1)


if __name__ == "__main__":
    main()