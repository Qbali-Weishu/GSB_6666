#!/usr/bin/env python3
import argparse
import subprocess
import sys
import os
import time
import csv
import shutil
import hashlib
from datetime import datetime, timedelta
import re
import glob

class IntegrationTest:
    def __init__(self, simulator_config, detector_config, alert_config, timeout=60):
        self.simulator_config = simulator_config
        self.detector_config = detector_config
        self.alert_config = alert_config
        self.timeout = timeout
        
        # Parse simulator config
        self.pcap_file = simulator_config.get('pcap', '')
        self.playbook_file = simulator_config.get('playbook', '')
        self.interface = simulator_config.get('interface', 'eth0')
        self.rate = simulator_config.get('rate', 100.0)
        self.timestamp_log = simulator_config.get('log', 'attack_timestamps.csv')
        self.use_original_timing = simulator_config.get('use_original_timing', False)
        self.simulator_timeout = simulator_config.get('timeout', None)
        self.no_tcp_handshake = simulator_config.get('no_tcp_handshake', False)
        
        # Parse detector config
        self.detector_cmd = detector_config.get('command', '')
        self.detector_log = detector_config.get('log_file', '')
        self.detector_log_dir = detector_config.get('log_dir', '')
        self.detector_startup_time = detector_config.get('startup_time', 5)
        self.detector_ready_pattern = detector_config.get('ready_pattern', '')
        self.detector_poll_interval = detector_config.get('poll_interval', 1)
        self.detector_max_polls = detector_config.get('max_polls', 30)
        
        # Parse alert config
        self.alert_patterns = self._parse_alert_patterns(alert_config)
        self.time_window = alert_config.get('time_window', 10)
        self.timestamp_pattern = alert_config.get('timestamp_pattern', 
            r'(\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[+-]\d{2}:\d{2})?)')
        
        # Processes
        self.simulator_process = None
        self.detector_process = None
    
    def _parse_alert_patterns(self, alert_config):
        """Parse alert matching patterns from configuration"""
        patterns = {}
        
        # Get patterns from config
        config_patterns = alert_config.get('patterns', {})
        
        # Default patterns if not specified
        default_patterns = {
            'sql_injection': r'(sql.*injection|union.*select|drop.*table|insert.*into|delete.*from)',
            'xss': r'(xss|cross.*site.*scripting|<script.*>|javascript:|onerror=|onload=)',
            'port_scan': r'(port.*scan|nmap|syn.*scan|stealth.*scan|fin.*scan)',
            'brute_force': r'(brute.*force|failed.*login.*attempt|authentication.*failure|invalid.*credentials)',
            'command_injection': r'(command.*injection|;.*ls|;.*cat|;.*rm|\|\|.*|\$\(.*\)|\`.*\`)',
            'default': r'(alert|attack|malicious|suspicious|threat|blocked|detected)'
        }
        
        # Merge config patterns with defaults
        for name, pattern in default_patterns.items():
            if name in config_patterns:
                patterns[name] = re.compile(config_patterns[name], re.IGNORECASE)
            else:
                patterns[name] = re.compile(pattern, re.IGNORECASE)
        
        # Add any additional patterns from config
        for name, pattern in config_patterns.items():
            if name not in patterns:
                patterns[name] = re.compile(pattern, re.IGNORECASE)
        
        return patterns
    
    def _clear_old_logs(self):
        """Clear old log files before test"""
        print("\n[Pre-test] Clearing old log files...")
        
        # Clear detector log
        if self.detector_log and os.path.exists(self.detector_log):
            try:
                if os.path.isfile(self.detector_log):
                    os.remove(self.detector_log)
                    print(f"  Cleared: {self.detector_log}")
                elif os.path.isdir(self.detector_log):
                    # If it's a directory, clear contents
                    for f in os.listdir(self.detector_log):
                        f_path = os.path.join(self.detector_log, f)
                        try:
                            if os.path.isfile(f_path):
                                os.remove(f_path)
                            elif os.path.isdir(f_path):
                                shutil.rmtree(f_path)
                        except Exception as e:
                            print(f"  Warning: Could not clear {f_path}: {e}")
                    print(f"  Cleared contents of: {self.detector_log}")
            except Exception as e:
                print(f"  Warning: Could not clear {self.detector_log}: {e}")
        
        # Clear detector log directory if specified
        if self.detector_log_dir and os.path.exists(self.detector_log_dir):
            try:
                for f in os.listdir(self.detector_log_dir):
                    f_path = os.path.join(self.detector_log_dir, f)
                    try:
                        if os.path.isfile(f_path):
                            os.remove(f_path)
                        elif os.path.isdir(f_path):
                            shutil.rmtree(f_path)
                    except Exception as e:
                        print(f"  Warning: Could not clear {f_path}: {e}")
                print(f"  Cleared contents of: {self.detector_log_dir}")
            except Exception as e:
                print(f"  Warning: Could not clear log directory {self.detector_log_dir}: {e}")
        
        # Clear timestamp log
        if self.timestamp_log and os.path.exists(self.timestamp_log):
            try:
                os.remove(self.timestamp_log)
                print(f"  Cleared: {self.timestamp_log}")
            except Exception as e:
                print(f"  Warning: Could not clear {self.timestamp_log}: {e}")
        
        print("  Old logs cleared successfully.")
    
    def _validate_files(self):
        """Validate required files before test"""
        print("\n[Pre-test] Validating required files...")
        
        # Validate pcap file
        if self.pcap_file:
            if not os.path.exists(self.pcap_file):
                print(f"  Error: Pcap file not found: {self.pcap_file}")
                return False
            if not os.path.isfile(self.pcap_file):
                print(f"  Error: Not a file: {self.pcap_file}")
                return False
            
            # Compute checksum
            try:
                with open(self.pcap_file, 'rb') as f:
                    file_hash = hashlib.md5()
                    chunk = f.read(8192)
                    while chunk:
                        file_hash.update(chunk)
                        chunk = f.read(8192)
                    print(f"  Pcap file: {self.pcap_file}")
                    print(f"  MD5 checksum: {file_hash.hexdigest()}")
                    print(f"  File size: {os.path.getsize(self.pcap_file)} bytes")
            except Exception as e:
                print(f"  Warning: Could not compute checksum for {self.pcap_file}: {e}")
        else:
            print("  Warning: No pcap file specified (will only send attack traffic)")
        
        # Validate playbook file
        if not self.playbook_file:
            print("  Error: No attack playbook specified")
            return False
        
        if not os.path.exists(self.playbook_file):
            print(f"  Error: Attack playbook not found: {self.playbook_file}")
            return False
        
        if not os.path.isfile(self.playbook_file):
            print(f"  Error: Not a file: {self.playbook_file}")
            return False
        
        # Validate YAML format
        try:
            import yaml
            with open(self.playbook_file, 'r') as f:
                attacks = yaml.safe_load(f)
                print(f"  Attack playbook: {self.playbook_file}")
                print(f"  Number of attacks: {len(attacks)}")
                
                # Compute checksum
                with open(self.playbook_file, 'rb') as f:
                    file_hash = hashlib.md5()
                    chunk = f.read(8192)
                    while chunk:
                        file_hash.update(chunk)
                        chunk = f.read(8192)
                    print(f"  MD5 checksum: {file_hash.hexdigest()}")
        except Exception as e:
            print(f"  Error: Invalid YAML format in {self.playbook_file}: {e}")
            return False
        
        print("  File validation successful.")
        return True
    
    def _poll_detector_ready(self):
        """Poll detector to confirm it's ready"""
        if not self.detector_ready_pattern:
            print("  No ready pattern specified. Assuming detector is ready.")
            return True
        
        print(f"  Polling detector for ready state (pattern: {self.detector_ready_pattern})...")
        pattern = re.compile(self.detector_ready_pattern, re.IGNORECASE)
        
        for i in range(self.detector_max_polls):
            # Check if process is still running
            if self.detector_process.poll() is not None:
                stdout, stderr = self.detector_process.communicate()
                print(f"  Detector process terminated unexpectedly.")
                print(f"  STDOUT: {stdout}")
                print(f"  STDERR: {stderr}")
                return False
            
            # Check log file for ready pattern
            if self.detector_log and os.path.exists(self.detector_log):
                try:
                    with open(self.detector_log, 'r') as f:
                        content = f.read()
                        if pattern.search(content):
                            print(f"  Detector is ready (found pattern after {i+1} polls).")
                            return True
                except Exception as e:
                    pass
            
            # Wait before next poll
            time.sleep(self.detector_poll_interval)
        
        print(f"  Warning: Detector did not signal ready after {self.detector_max_polls} polls.")
        print("  Continuing with test anyway...")
        return True
    
    def start_detector(self):
        """Start the IDS/WAF detection tool"""
        if not self.detector_cmd:
            print("Warning: No detector command specified. Skipping detector startup.")
            return True
        
        print(f"Starting detector: {self.detector_cmd}")
        try:
            # Start detector process
            self.detector_process = subprocess.Popen(
                self.detector_cmd,
                shell=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True
            )
            
            # Initial wait
            print(f"  Waiting {self.detector_startup_time} seconds for detector to initialize...")
            time.sleep(self.detector_startup_time)
            
            # Check if process is still running
            if self.detector_process.poll() is not None:
                stdout, stderr = self.detector_process.communicate()
                print(f"Detector failed to start. Exit code: {self.detector_process.returncode}")
                print(f"STDOUT: {stdout}")
                print(f"STDERR: {stderr}")
                return False
            
            # Poll for ready state
            if not self._poll_detector_ready():
                print("Detector failed to become ready.")
                return False
            
            print("Detector started successfully.")
            return True
            
        except Exception as e:
            print(f"Error starting detector: {e}")
            return False
    
    def stop_detector(self):
        """Stop the detector process"""
        if self.detector_process and self.detector_process.poll() is None:
            print("Stopping detector...")
            try:
                self.detector_process.terminate()
                try:
                    self.detector_process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    self.detector_process.kill()
                    self.detector_process.wait()
                print("Detector stopped.")
            except Exception as e:
                print(f"Error stopping detector: {e}")
    
    def run_simulator(self):
        """Run the traffic simulator"""
        # Build simulator command
        cmd_parts = [
            "python3", "simulator.py",
            "--pcap", self.pcap_file if self.pcap_file else "/dev/null",
            "--playbook", self.playbook_file,
            "--interface", self.interface,
            "--rate", str(self.rate),
            "--log", self.timestamp_log
        ]
        
        if self.use_original_timing:
            cmd_parts.append("--use-original-timing")
        
        if self.simulator_timeout:
            cmd_parts.extend(["--timeout", str(self.simulator_timeout)])
        
        if self.no_tcp_handshake:
            cmd_parts.append("--no-tcp-handshake")
        
        simulator_cmd = " ".join(cmd_parts)
        
        print(f"Starting simulator: {simulator_cmd}")
        try:
            # Run simulator and wait for it to complete
            result = subprocess.run(
                simulator_cmd,
                shell=True,
                capture_output=True,
                text=True,
                timeout=self.timeout
            )
            
            print("Simulator output:")
            print(result.stdout)
            if result.stderr:
                print("Simulator errors:")
                print(result.stderr)
            
            if result.returncode == 0:
                print("Simulator completed successfully.")
                return True
            else:
                print(f"Simulator failed with exit code: {result.returncode}")
                return False
                
        except subprocess.TimeoutExpired:
            print(f"Simulator timed out after {self.timeout} seconds.")
            return False
        except Exception as e:
            print(f"Error running simulator: {e}")
            return False
    
    def load_attack_timestamps(self):
        """Load attack timestamps from log file"""
        attacks = []
        if not os.path.exists(self.timestamp_log):
            print(f"Warning: Timestamp log file not found: {self.timestamp_log}")
            return attacks
        
        try:
            with open(self.timestamp_log, 'r') as f:
                reader = csv.DictReader(f)
                for row in reader:
                    attack = {
                        'timestamp': datetime.fromisoformat(row['timestamp']),
                        'attack_id': row['attack_id'],
                        'attack_name': row['attack_name'],
                        'packet_count': int(row['packet_count']),
                        'status': row['status']
                    }
                    if 'checksum' in row:
                        attack['checksum'] = row['checksum']
                    attacks.append(attack)
            print(f"Loaded {len(attacks)} attack timestamps from log.")
        except Exception as e:
            print(f"Error loading attack timestamps: {e}")
        
        return attacks
    
    def check_alerts(self, attacks):
        """
        Check if alerts were generated for each attack
        Uses configurable alert patterns
        """
        if not self.detector_log:
            print("Warning: No detector log file specified.")
            return {}
        
        # Find all log files (support glob patterns)
        log_files = []
        if '*' in self.detector_log or '?' in self.detector_log:
            log_files = glob.glob(self.detector_log)
        elif os.path.isdir(self.detector_log):
            # If it's a directory, get all files in it
            for root, dirs, files in os.walk(self.detector_log):
                for f in files:
                    log_files.append(os.path.join(root, f))
        elif os.path.exists(self.detector_log):
            log_files = [self.detector_log]
        
        if not log_files:
            print(f"Warning: No detector log files found matching: {self.detector_log}")
            return {}
        
        print(f"Checking alerts in {len(log_files)} log file(s)...")
        
        # Read all log content
        log_content = ""
        for log_file in log_files:
            try:
                with open(log_file, 'r') as f:
                    log_content += f.read() + "\n"
                print(f"  Read: {log_file} ({os.path.getsize(log_file)} bytes)")
            except Exception as e:
                print(f"  Warning: Could not read {log_file}: {e}")
        
        if not log_content.strip():
            print("Warning: No log content found.")
            return {}
        
        # Compile timestamp pattern
        timestamp_pattern = re.compile(self.timestamp_pattern)
        
        results = {}
        
        for attack in attacks:
            attack_id = attack['attack_id']
            attack_name = attack['attack_name']
            attack_time = attack['timestamp']
            attack_status = attack['status']
            
            if attack_status != 'success':
                results[attack_id] = {
                    'status': 'skipped',
                    'reason': f'Attack injection failed: {attack_status}',
                    'alerts_found': 0
                }
                continue
            
            # Calculate time window
            window_start = attack_time - timedelta(seconds=self.time_window)
            window_end = attack_time + timedelta(seconds=self.time_window)
            
            # Look for relevant alerts in the time window
            alerts_found = 0
            relevant_alerts = []
            
            # Split log into lines and check each line
            lines = log_content.split('\n')
            for line in lines:
                if not line.strip():
                    continue
                
                # Try to extract timestamp from line
                timestamp_match = timestamp_pattern.search(line)
                if timestamp_match:
                    try:
                        # Parse timestamp
                        ts_str = timestamp_match.group(1)
                        # Handle both 'T' separator and space separator
                        ts_str = ts_str.replace(' ', 'T')
                        log_time = datetime.fromisoformat(ts_str)
                        
                        # Check if log entry is within our time window
                        if window_start <= log_time <= window_end:
                            # Check if this line contains an alert matching the attack
                            attack_lower = attack_name.lower()
                            matched = False
                            
                            # Try to match by attack name against pattern names
                            for pattern_name, pattern in self.alert_patterns.items():
                                if pattern_name in attack_lower:
                                    if pattern.search(line):
                                        matched = True
                                        break
                            
                            # If not matched by name, try all patterns
                            if not matched:
                                for pattern_name, pattern in self.alert_patterns.items():
                                    if pattern.search(line):
                                        matched = True
                                        break
                            
                            if matched:
                                alerts_found += 1
                                relevant_alerts.append(line)
                    except ValueError:
                        continue
                    except Exception as e:
                        continue
            
            results[attack_id] = {
                'status': 'checked',
                'attack_name': attack_name,
                'attack_time': attack_time.isoformat(),
                'window_start': window_start.isoformat(),
                'window_end': window_end.isoformat(),
                'time_window_seconds': self.time_window,
                'alerts_found': alerts_found,
                'relevant_alerts': relevant_alerts
            }
            
            if alerts_found > 0:
                print(f"✓ Attack {attack_id} ({attack_name}): {alerts_found} alert(s) found")
            else:
                print(f"✗ Attack {attack_id} ({attack_name}): No alerts found in time window")
        
        return results
    
    def run_test(self):
        """Run the complete integration test"""
        print("=" * 60)
        print("Starting IDS/WAF Integration Test")
        print("=" * 60)
        
        try:
            # Step 0: Pre-test validation and setup
            print("\n[Step 0] Pre-test setup...")
            
            # Validate files
            if not self._validate_files():
                print("File validation failed. Aborting test.")
                return False
            
            # Clear old logs
            self._clear_old_logs()
            
            # Step 1: Start detector
            print("\n[Step 1] Starting detection tool...")
            if not self.start_detector():
                print("Failed to start detector. Aborting test.")
                return False
            
            # Step 2: Run simulator
            print("\n[Step 2] Running traffic simulator...")
            simulator_success = self.run_simulator()
            
            # Give detector some time to process and log alerts
            print("\nWaiting for detector to process traffic...")
            time.sleep(5)
            
            # Step 3: Load attack timestamps
            print("\n[Step 3] Loading attack timestamps...")
            attacks = self.load_attack_timestamps()
            
            if not attacks:
                print("No attack timestamps found. Cannot verify alerts.")
                return False
            
            # Step 4: Check for alerts
            print("\n[Step 4] Checking for corresponding alerts...")
            results = self.check_alerts(attacks)
            
            # Step 5: Generate report
            print("\n" + "=" * 60)
            print("Test Report")
            print("=" * 60)
            
            total_attacks = len(attacks)
            successful_attacks = sum(1 for a in attacks if a['status'] == 'success')
            attacks_with_alerts = sum(1 for r in results.values() 
                                      if r.get('status') == 'checked' and r.get('alerts_found', 0) > 0)
            
            print(f"\nTotal attacks in playbook: {total_attacks}")
            print(f"Successfully injected attacks: {successful_attacks}")
            print(f"Attacks detected with alerts: {attacks_with_alerts}")
            
            if successful_attacks > 0:
                detection_rate = (attacks_with_alerts / successful_attacks) * 100
                print(f"Detection rate: {detection_rate:.1f}%")
            else:
                print("Detection rate: N/A (no successful attacks)")
            
            print(f"\nAlert time window: ±{self.time_window} seconds")
            print(f"Number of alert patterns: {len(self.alert_patterns)}")
            
            print("\nDetailed Results:")
            for attack_id, result in results.items():
                if result['status'] == 'checked':
                    status = "✓ DETECTED" if result['alerts_found'] > 0 else "✗ NOT DETECTED"
                    print(f"  {attack_id} ({result['attack_name']}): {status} ({result['alerts_found']} alerts)")
                    
                    # Show sample alerts if found
                    if result['alerts_found'] > 0 and result.get('relevant_alerts'):
                        for i, alert in enumerate(result['relevant_alerts'][:3]):
                            print(f"    Sample alert {i+1}: {alert[:100]}...")
                else:
                    print(f"  {attack_id}: {result['status']} - {result.get('reason', 'Unknown')}")
            
            # Return True if all successful attacks were detected
            return (successful_attacks > 0 and attacks_with_alerts == successful_attacks)
                
        finally:
            # Always stop the detector
            self.stop_detector()

def load_config(config_file):
    """Load configuration from YAML file"""
    import yaml
    try:
        with open(config_file, 'r') as f:
            return yaml.safe_load(f)
    except Exception as e:
        print(f"Error loading configuration file: {e}")
        sys.exit(1)

def main():
    parser = argparse.ArgumentParser(description='Integration Test for IDS/WAF Testing')
    parser.add_argument('--config', required=True, help='Test configuration YAML file')
    parser.add_argument('--timeout', type=int, default=60, help='Timeout in seconds for simulator (default: 60)')
    parser.add_argument('--clear-logs', action='store_true', help='Clear old logs before test (default: True)')
    parser.add_argument('--no-clear-logs', action='store_true', help='Do not clear old logs before test')
    
    args = parser.parse_args()
    
    # Load configuration
    if not os.path.exists(args.config):
        print(f"Error: Configuration file not found: {args.config}")
        sys.exit(1)
    
    config = load_config(args.config)
    
    # Create and run test
    test = IntegrationTest(
        simulator_config=config.get('simulator', {}),
        detector_config=config.get('detector', {}),
        alert_config=config.get('alert_matching', {}),
        timeout=args.timeout
    )
    
    # Override clear logs setting if specified
    if args.no_clear_logs:
        # We'll handle this by not calling _clear_old_logs if explicitly disabled
        pass
    
    success = test.run_test()
    
    if success:
        print("\n✓ All tests passed!")
        sys.exit(0)
    else:
        print("\n✗ Some tests failed!")
        sys.exit(1)

if __name__ == "__main__":
    main()
