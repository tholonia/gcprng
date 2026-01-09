#!/usr/bin/env python3
"""
Analyze the randomness of captured RNG data
Detects patterns, measures entropy, and performs statistical tests
"""
from pathlib import Path
import sys
from collections import Counter
import math

OUTPUT_DIR = Path("/home/jw/nvm/rng_captures")
STREAM_FILE = OUTPUT_DIR / "rng_stream.hex"

def calculate_entropy(data):
    """Calculate Shannon entropy of the data"""
    if not data:
        return 0
    
    # Count frequency of each value
    counts = Counter(data)
    length = len(data)
    
    # Calculate entropy: H = -Σ(p(x) * log2(p(x)))
    entropy = 0
    for count in counts.values():
        probability = count / length
        if probability > 0:
            entropy -= probability * math.log2(probability)
    
    return entropy

def detect_patterns(data, window_size=10):
    """Detect repeating patterns in the data"""
    patterns = []
    
    # Look for repeating sequences
    for i in range(len(data) - window_size * 2):
        window = tuple(data[i:i+window_size])
        # Check if this pattern repeats
        for j in range(i + window_size, len(data) - window_size):
            if tuple(data[j:j+window_size]) == window:
                patterns.append({
                    'pattern': window,
                    'start': i,
                    'repeat_at': j,
                    'length': window_size
                })
                break
    
    return patterns

def analyze_oscillations(data, threshold=5):
    """Detect regular oscillations (sawtooth patterns)"""
    oscillations = []
    in_oscillation = False
    osc_start = 0
    osc_values = []
    
    for i in range(1, len(data)):
        diff = abs(data[i] - data[i-1])
        
        # Detect if we're in a regular oscillation
        if diff > threshold:
            if not in_oscillation:
                in_oscillation = True
                osc_start = i - 1
                osc_values = [data[i-1], data[i]]
            else:
                osc_values.append(data[i])
        else:
            if in_oscillation and len(osc_values) >= 4:
                # Check if it's a regular pattern
                osc_values_set = set(osc_values)
                if len(osc_values_set) <= 4:  # Only a few distinct values
                    oscillations.append({
                        'start': osc_start,
                        'end': i,
                        'length': i - osc_start,
                        'values': list(osc_values_set),
                        'pattern': osc_values[:min(20, len(osc_values))]
                    })
            in_oscillation = False
            osc_values = []
    
    return oscillations

def chi_square_test(data):
    """Perform chi-square test for uniformity"""
    if not data:
        return None
    
    # Expected frequency for uniform distribution (256 possible values)
    n = len(data)
    expected = n / 256
    
    # Count actual frequencies
    counts = Counter(data)
    
    # Calculate chi-square statistic
    chi_square = 0
    for value in range(256):
        observed = counts.get(value, 0)
        chi_square += ((observed - expected) ** 2) / expected
    
    # Degrees of freedom = 255
    # For large n, chi-square should be around 255 if uniform
    return {
        'chi_square': chi_square,
        'degrees_of_freedom': 255,
        'expected_chi_square': 255,
        'p_value_approx': 'high' if abs(chi_square - 255) < 50 else 'low'
    }

def analyze_range(data, start, end, label=""):
    """Analyze a specific range of data"""
    if start < 0 or end > len(data) or start >= end:
        return None
    
    range_data = data[start:end]
    if not range_data:
        return None
    
    entropy = calculate_entropy(range_data)
    counts = Counter(range_data)
    
    return {
        'label': label or f"Range {start}-{end}",
        'length': len(range_data),
        'entropy': entropy,
        'unique_values': len(set(range_data)),
        'value_range': (min(range_data), max(range_data)),
        'most_common': counts.most_common(5),
        'data': range_data
    }

def analyze_stream_file(filename):
    """Analyze the stream file for randomness"""
    if not filename.exists():
        print(f"Error: File {filename} not found")
        return
    
    print(f"Analyzing: {filename}\n")
    
    # Read data - detect if file contains hex or decimal values
    data = []
    is_hex_file = filename.suffix == '.hex' or 'hex' in filename.name.lower()
    
    with open(filename, 'r') as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                if is_hex_file:
                    # Parse as hex (base 16)
                    value = int(line, 16)
                else:
                    # Parse as decimal
                    value = int(line)
                if 0 <= value <= 255:  # Valid byte value
                    data.append(value)
            except ValueError:
                # Skip invalid lines
                continue
    
    if not data:
        print("No valid data found in file")
        return
    
    print(f"Total values: {len(data)}")
    print(f"Value range: {min(data)} - {max(data)}")
    print(f"Unique values: {len(set(data))} / 256 possible")
    print()
    
    # Calculate entropy (max is 8.0 for 256 equally likely values)
    entropy = calculate_entropy(data)
    max_entropy = 8.0  # log2(256)
    print(f"Shannon Entropy: {entropy:.4f} / {max_entropy:.4f} ({entropy/max_entropy*100:.1f}%)")
    if entropy < max_entropy * 0.9:
        print("  ⚠️  WARNING: Low entropy suggests non-random data!")
    print()
    
    # Chi-square test
    print("Chi-Square Test for Uniformity:")
    chi_result = chi_square_test(data)
    if chi_result:
        print(f"  Chi-square statistic: {chi_result['chi_square']:.2f}")
        print(f"  Expected (uniform): ~{chi_result['expected_chi_square']}")
        diff = abs(chi_result['chi_square'] - chi_result['expected_chi_square'])
        if diff > 50:
            print(f"  ⚠️  WARNING: Large deviation ({diff:.2f}) suggests non-uniform distribution!")
        else:
            print(f"  ✓ Distribution appears uniform")
    print()
    
    # Detect oscillations
    print("Detecting Oscillations/Patterns:")
    oscillations = analyze_oscillations(data)
    if oscillations:
        print(f"  ⚠️  Found {len(oscillations)} oscillation pattern(s):")
        for i, osc in enumerate(oscillations[:5], 1):  # Show first 5
            print(f"    Pattern {i}: positions {osc['start']}-{osc['end']} (length {osc['length']})")
            print(f"      Distinct values: {osc['values']}")
            print(f"      Sample pattern: {osc['pattern'][:10]}...")
    else:
        print("  ✓ No obvious oscillation patterns detected")
    print()
    
    # Detect repeating sequences
    print("Detecting Repeating Sequences:")
    patterns = detect_patterns(data, window_size=5)
    if patterns:
        print(f"  ⚠️  Found {len(patterns)} repeating pattern(s):")
        for i, pat in enumerate(patterns[:5], 1):  # Show first 5
            print(f"    Pattern {i}: repeats at positions {pat['start']} and {pat['repeat_at']}")
            print(f"      Sequence: {pat['pattern']}")
    else:
        print("  ✓ No obvious repeating sequences detected")
    print()
    
    # Value distribution
    print("Value Distribution Analysis:")
    counts = Counter(data)
    most_common = counts.most_common(10)
    least_common = [item for item in counts.items() if item[1] == min(counts.values())][:10]
    
    print(f"  Most frequent values:")
    for value, count in most_common:
        percentage = (count / len(data)) * 100
        print(f"    {value}: {count} times ({percentage:.2f}%)")
        if percentage > 1.0:  # More than 1% suggests bias
            print(f"      ⚠️  WARNING: This value appears more frequently than expected!")
    
    if len(least_common) > 0:
        print(f"  Least frequent values (appearing {min(counts.values())} times):")
        for value, count in least_common[:10]:
            print(f"    {value}")
    print()
    
    # Analyze specific ranges (especially around known patterns)
    print("Range-Specific Analysis:")
    print("=" * 60)
    
    # Analyze the oscillatory region if it exists (around positions 100-130)
    if len(data) > 130:
        range_analysis = analyze_range(data, 100, 130, "Oscillatory Region (100-130)")
        if range_analysis:
            print(f"\n{range_analysis['label']}:")
            print(f"  Entropy: {range_analysis['entropy']:.4f} / 8.0000")
            print(f"  Unique values: {range_analysis['unique_values']} / {range_analysis['length']}")
            print(f"  Value range: {range_analysis['value_range'][0]} - {range_analysis['value_range'][1]}")
            print(f"  Most common values: {range_analysis['most_common']}")
    
    # Analyze regions around value 23 occurrences
    value_23_positions = [i for i, v in enumerate(data) if v == 23]
    if value_23_positions:
        print(f"\nValue 23 Bias Analysis:")
        print(f"  Value 23 appears {len(value_23_positions)} times at positions: {value_23_positions[:10]}...")
        
        # Check what values appear before/after 23
        before_23 = []
        after_23 = []
        for pos in value_23_positions[:20]:  # Analyze first 20 occurrences
            if pos > 0:
                before_23.append(data[pos - 1])
            if pos < len(data) - 1:
                after_23.append(data[pos + 1])
        
        if before_23:
            before_counts = Counter(before_23)
            print(f"  Values appearing BEFORE 23 (sample): {dict(before_counts.most_common(5))}")
        if after_23:
            after_counts = Counter(after_23)
            print(f"  Values appearing AFTER 23 (sample): {dict(after_counts.most_common(5))}")
    
    # Overall assessment
    print("\n" + "=" * 60)
    print("Overall Assessment:")
    entropy_ratio = entropy / max_entropy
    chi_deviation = abs(chi_result['chi_square'] - chi_result['expected_chi_square']) if chi_result else 0
    
    if entropy_ratio > 0.98 and chi_deviation < 30:
        print("  ✓ Data appears RANDOM - entropy is high and distribution is uniform")
    elif entropy_ratio > 0.95 and chi_deviation < 60:
        print("  ⚠️  Data shows MINOR ANOMALIES - entropy is good but some statistical deviations")
    else:
        print("  ⚠️  Data shows SIGNIFICANT ANOMALIES - may not be truly random")
    
    print(f"\n  Key Metrics:")
    print(f"    - Entropy: {entropy_ratio*100:.1f}% of maximum (target: >95%)")
    print(f"    - Chi-square deviation: {chi_deviation:.2f} (target: <30)")
    print(f"    - Oscillation patterns: {len(oscillations)} detected")
    print(f"    - Value bias: Value 23 appears {counts.get(23, 0)} times (expected: ~{len(data)//256:.1f})")

if __name__ == '__main__':
    if len(sys.argv) > 1:
        stream_file = Path(sys.argv[1])
    else:
        stream_file = STREAM_FILE
    
    analyze_stream_file(stream_file)

