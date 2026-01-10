# RNG Capture Tool

A Python tool for capturing, processing, and analyzing random number generator (RNG) data from network packets.

## Overview

This tool captures network packets from a Global Consciousness Project 2.0 (GCP2) RNG device, extracts random data payloads, processes them using either modulo or normalization, and saves the results in multiple formats. It includes analysis tools to detect patterns and measure randomness quality.

### Global Consciousness Project 2.0

This tool is designed to work with RNG devices from the **Global Consciousness Project 2.0** (GCP2), which maintains a global network of random number generators to study collective consciousness effects.

- **GCP2 Website**: [https://gcp2.net](https://gcp2.net)
- **Data & Results Panel**: [https://gcp2.net/data-results](https://gcp2.net/data-results)
- **HeartMath GCI Live Data**: [https://www.heartmath.org/gci/gcms/live-data/global-consciousness-project/](https://www.heartmath.org/gci/gcms/live-data/global-consciousness-project/)

The tool is optimized to handle GCP2-specific protocol patterns (e.g., "23 3 3 0/1" headers) and extract high-quality random data from the network packets.

## Features

- **Packet Capture**: Captures IP packets from a specified RNG device
- **Protocol Header Stripping**: Automatically detects and removes protocol headers (e.g., "23 3 3 0" pattern)
- **Data Processing**: 
  - Sums all byte values in each packet
  - Reduces to 0-255 range using either modulo or normalization
- **Multiple Output Formats**: Saves data as hex and decimal values
- **Filtering**: Filters out non-random protocol packets (HTTP/UPnP)
- **Randomness Analysis**: Includes tools to analyze entropy, detect patterns, and measure randomness quality

## Requirements

- Python 3.x
- scapy (`pip install scapy`)
- Root/sudo access (required for packet capture)

## Installation

```bash
# Clone or navigate to the project directory
cd /home/jw/src/rngcap

# Install dependencies
pip install scapy

# Make scripts executable
chmod +x capture.py analyze_randomness.py
```

## Configuration

Edit `capture.py` to configure:

```python
# ====== CONFIG ======
RNG_IP = "192.168.1.32"              # IP address of RNG device
INTERFACE = "enp4s0"                 # Network interface to capture on
OUTPUT_DIR = Path("/home/jw/nvm/rng_captures")  # Output directory
DEBUG_MODE = False                    # Show all packets (not just RNG_IP)
SAVE_ALL_DATA_PACKETS = True          # Save all data packets (not just RNG)
STRIP_PROTOCOL_HEADER = True          # Strip protocol headers
FILTER_NON_RANDOM = True              # Filter HTTP/UPnP packets
MIN_RANDOM_DATA_SIZE = 8              # Minimum data size to process
MIN_DATA_SIZE_TO_SAVE = 32           # Only save packets >= this size (None = all)
USE_NORMALIZATION = True              # Use normalization (default, recommended). Set False for modulo
# ====================
```

## Usage

### Basic Capture

```bash
# Capture unlimited packets (default)
sudo ./capture.py

# Capture only 1000 packets
sudo ./capture.py -n 1000

# Capture 500 packets
sudo ./capture.py --max-packets 500
```

### Command Line Options

- `-n, --max-packets N`: Maximum number of packets to save (0 = unlimited, default: 0)

### Output Files

The tool creates two stream files in the output directory:

- **`rng_stream.hex`**: Hex values (one per line, e.g., `a3`, `7f`, `c3`)
- **`rng_stream.dec`**: Decimal values (one per line, e.g., `163`, `127`, `195`)

Each line represents one packet's processed random data.

## Data Processing Methods

### Normalization (Default - Recommended)

- Formula: `round((sum / (packet_size * 255)) * 255)`
- Scales linearly based on packet size
- Preserves relative differences between packets
- Produces more uniform distribution
- Avoids bias from wrapping artifacts
- **This is the default method**

### Modulo (Alternative)

- Formula: `sum % 256`
- Wraps values around (256 → 0, 257 → 1, etc.)
- Simpler computation but may introduce bias
- Can create clustering at certain values (especially 0)

To use modulo instead, set `USE_NORMALIZATION = False` in the config.

## Analysis Tools

### Randomness Analysis

Analyze the captured data for randomness quality:

```bash
# Analyze default stream file (rng_stream.hex)
python analyze_randomness.py

# Analyze a specific file
python analyze_randomness.py /path/to/rng_stream.dec
```

The analysis tool provides:

- **Shannon Entropy**: Measures information content (target: >95% of maximum)
- **Chi-Square Test**: Tests for uniform distribution
- **Oscillation Detection**: Finds repeating patterns
- **Value Distribution**: Identifies biased values
- **Range Analysis**: Analyzes specific data ranges

### Example Analysis Output

```
Analyzing: /home/jw/nvm/rng_captures/rng_stream.hex

Total values: 1000
Value range: 0 - 255
Unique values: 251 / 256 possible

Shannon Entropy: 7.7867 / 8.0000 (97.3%)

Chi-Square Test for Uniformity:
  Chi-square statistic: 277.44
  Expected (uniform): ~255
  ✓ Distribution appears uniform

Detecting Oscillations/Patterns:
  ✓ No obvious oscillation patterns detected

Detecting Repeating Sequences:
  ✓ No obvious repeating sequences detected

Value Distribution Analysis:
  Most frequent values:
    155: 13 times (1.30%)
      ⚠️  WARNING: This value appears more frequently than expected!
    202: 9 times (0.90%)
    91: 9 times (0.90%)
    248: 8 times (0.80%)
    97: 8 times (0.80%)

Overall Assessment:
  ⚠️  Data shows MINOR ANOMALIES - entropy is good but some statistical deviations

  Key Metrics:
    - Entropy: 97.3% of maximum (target: >95%)
    - Chi-square deviation: 22.44 (target: <30)
    - Oscillation patterns: 0 detected
    - Value bias: Value 23 appears 6 times (expected: ~3.0)
```

This example shows **good quality random data** with:
- ✅ High entropy (97.3% - above 95% target)
- ✅ Uniform distribution (chi-square within acceptable range)
- ✅ No oscillation patterns detected
- ✅ No repeating sequences
- ✅ Full value range coverage (251/256 unique values)

## File Structure

```
rngcap/
├── capture.py              # Main capture script
├── analyze_randomness.py   # Randomness analysis tool
├── decode_packet.py        # Packet decoder utility
├── convert_to_hex.py       # Binary to hex/ascii converter
└── README.md              # This file
```

## Protocol Detection

The tool automatically detects and strips GCP2-specific protocol headers:

- **"23 3 3 0/1" pattern**: Detects this GCP2 5-byte header pattern (0x17 0x03 0x03 [flag] [length]) and strips it. Tracks flag values (0 or 1) for statistics.
- **"/discover/" pattern**: Detects API discovery paths and strips headers
- **HTTP/UPnP packets**: Automatically filtered out if `FILTER_NON_RANDOM = True`

The tool includes GCP2-specific statistics tracking, showing counts of flag 0 vs flag 1 packets, packet size distributions, and total random bytes extracted.

## Troubleshooting

### No packets captured

- Verify the RNG device IP address is correct
- Check network interface name (`ip addr` or `ifconfig`)
- Ensure you have root/sudo permissions
- Verify the RNG device is sending data packets (not just ARP)

### Low entropy / Non-random patterns

- Normalization is used by default (should produce better results than modulo)
- If using modulo, try switching to normalization (`USE_NORMALIZATION = True`)
- Increase `MIN_DATA_SIZE_TO_SAVE` to filter out small packets
- Check if protocol headers are being properly stripped
- Verify the RNG device is functioning correctly

### Permission errors

- Ensure script is run with `sudo`
- Check output directory permissions
- Verify network interface permissions

## Examples

### Capture 1000 packets (normalization is default)

1. Run: `sudo ./capture.py -n 1000`
2. Analyze: `python analyze_randomness.py`
3. (Normalization is used by default; set `USE_NORMALIZATION = False` to use modulo instead)

### Filter only large packets

1. Set `MIN_DATA_SIZE_TO_SAVE = 128` in `capture.py`
2. Run: `sudo ./capture.py`
3. Only packets with 128+ bytes of random data will be saved

## Notes

- The tool processes packets in real-time
- Stream files are appended to (not overwritten)
- Each packet produces one hex and one decimal value
- Analysis can be run on existing stream files at any time

## License

This tool is provided as-is for research and analysis purposes.

