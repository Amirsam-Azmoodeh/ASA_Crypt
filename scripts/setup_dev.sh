
---

## 📁 ۳. پوشه `scripts/`

### `scripts/setup_dev.sh`
```bash
#!/bin/bash
# Setup development environment for ASA-Crypt

set -e

echo "🔧 Setting up ASA-Crypt development environment..."

# Check Python version
python_version=$(python3 -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')
echo "🐍 Python version: $python_version"

# Create virtual environment
echo "📦 Creating virtual environment..."
python3 -m venv venv
source venv/bin/activate

# Upgrade pip
echo "⬆️ Upgrading pip..."
pip install --upgrade pip

# Install development dependencies
echo "📥 Installing dependencies..."
pip install -e .[all]
pip install -r requirements-dev.txt

# Install pre-commit hooks
echo "🔗 Installing pre-commit hooks..."
pre-commit install

# Run tests
echo "🧪 Running tests..."
pytest tests/ -v

echo ""
echo "✅ Development environment ready!"
echo ""
echo "To activate the virtual environment, run:"
echo "  source venv/bin/activate"