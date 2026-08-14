# Secure Code Scanner

A lightweight Static Application Security Testing (SAST) tool built with Python.

Secure Code Scanner analyzes Python source code using the Abstract Syntax Tree (AST) and identifies potentially dangerous coding patterns.

## Features

- Python source code analysis
- AST-based static analysis
- Security rule engine
- Severity classification
- Source line detection
- Command-line interface
- Docker support
- Automated testing

## Security Checks

The current version detects:

- `eval()` usage
- `exec()` usage
- Shell execution APIs
- Potential hard-coded secrets

## Architecture

```text
Python Source Code
        |
        v
    AST Parser
        |
        v
 Security Rules
        |
        v
 Finding Engine
        |
        v
 Security Report