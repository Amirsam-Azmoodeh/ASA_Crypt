# 🤝 Contributing to ASA-Crypt

First off, thank you for considering contributing to ASA-Crypt! It's people like you that make ASA-Crypt such a great tool.

## 📋 Table of Contents

- [Code of Conduct](#code-of-conduct)
- [Getting Started](#getting-started)
- [How Can I Contribute?](#how-can-i-contribute)
- [Development Workflow](#development-workflow)
- [Style Guidelines](#style-guidelines)
- [Testing](#testing)
- [Documentation](#documentation)
- [Pull Request Process](#pull-request-process)
- [Community](#community)

## 📜 Code of Conduct

This project and everyone participating in it is governed by our [Code of Conduct](CODE_OF_CONDUCT.md). By participating, you are expected to uphold this code. Please report unacceptable behavior to [amirsamazmoodeh@gmail.com](mailto:amirsamazmoodeh@gmail.com).

## 🚀 Getting Started

### Prerequisites

- Python 3.8 or higher
- Git
- Basic understanding of cryptography concepts

### Setting Up Development Environment

1. **Fork the repository**

2. **Clone your fork**
   ```bash
   $ git clone https://github.com/your-username/ASA-Crypt.git
   $ cd ASA-Crypt

Create a virtual environment
bash

$ python -m venv venv
$ source venv/bin/activate  # On Windows: venv\Scripts\activate

Install development dependencies
bash

$ pip install -e .[dev]

Run tests to verify setup
bash

$ pytest -v tests/

💡 How Can I Contribute?
Types of Contributions
🐛 Reporting Bugs

    Ensure the bug was not already reported by searching on GitHub under Issues.

    If you're unable to find an open issue addressing the problem, open a new one.

    Use the bug report template to provide as much detail as possible.

🚀 Suggesting Enhancements

    Open a new issue with the feature request template.

    Clearly describe the feature and why it would be useful.

    Include examples of how the feature would be used.

📝 Improving Documentation

    Fix typos, clarify explanations, add examples.

    Documentation lives in the docs/ directory and in docstrings.

    All changes must maintain consistency with existing style.

🔧 Implementing Features or Fixes

    Comment on the issue you want to work on to avoid duplication.

    Follow the development workflow below.

    Write tests for your changes.

🔄 Development Workflow
1. Create a Branch
bash

$ git checkout -b feature/your-feature-name
# or
$ git checkout -b fix/your-bug-fix

2. Make Changes

    Write clean, readable code.

    Add type hints.

    Update docstrings.

    Add tests.

3. Run Tests
bash

$ pytest tests/ -v
$ pytest tests/ --cov=asa_crypt  # Check coverage

4. Format Code
bash

$ black .
$ isort .

5. Commit Changes
