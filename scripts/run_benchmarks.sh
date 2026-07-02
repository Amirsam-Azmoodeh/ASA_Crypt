#!/bin/bash
# Run all benchmarks

set -e

echo "🏃 Running ASA-Crypt benchmarks..."

# Run comprehensive benchmark
echo "📊 Running comprehensive benchmark..."
python benchmarks/benchmark_comprehensive.py

# Run professional benchmark
echo "📊 Running professional benchmark..."
python benchmarks/benchmark_professional.py

# Run comparison benchmark (requires cryptography)
echo "📊 Running comparison benchmark..."
python benchmarks/benchmark_comparison.py

echo ""
echo "✅ All benchmarks completed!"