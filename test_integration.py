#!/usr/bin/env python3
import argparse
import subprocess
import sys
import os
import time
import csv
from datetime import datetime, timedelta
import re

class IntegrationTest:
    def __init__(self, simulator_config, detector_config, timeout=60):
        self.simulator_config = simulator_config
        self.detector_config = detector_config
        self.timeout = timeout
        
        # Parse simulator config
        self.pcap_file = simulator_config.get('pcap', '')
        self.playbook_file = simulator_config.get('playbook', '')
        self.interface = simulator_config.get('interface', 'eth0')
        self.rate = simulator_config.get('rate', 100.0)
        self.timestamp_log = simulator_config.get('log', 'attack_timestamps.csv')
        
        # Parse detector config
        self.detector_cmd = detector_config.get('command', '')
        self.detector_log = detector_config.get('log_file', '')
        self.detector_startup_time = detector_config.get('startup_time', 5)
        
        # Processes
        self.simulator_process = None
        self.detector_process = None
        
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
            
            # Wait for detector to initialize
            print(f"Waiting {self.detector_startup_time} seconds for detector to initialize...")
            time.sleep(self.detector_startup_time)
            
            # Check if process is still running
            if self.detector_process.poll() is not None:
                stdout, stderr = self.detector_process.communicate()
                print(f"Detector failed to start. Exit code: {self.detector_process.returncode}")
                print(f"STDOUT: {stdout}")
                print(f"STDERR: {stderr}")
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
            self.detector_process.terminate()
            try:
                self.detector_process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.detector_process.kill()
                self.detector_process.wait()
            print("Detector stopped.")
    
    def run_simulator(self):
        """Run the traffic simulator"""
        simulator_cmd = (
            f"python3 simulator.py "
            f"--pcap {self.pcap_file} "
            f"--playbook {self.playbook_file} "
            f"--interface {self.interface} "
            f"--rate {self.rate} "
            f"--log {self.timestamp_log}"
        )
        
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
                    attacks.append({
                        'timestamp': datetime.fromisoformat(row['timestamp']),
                        'attack_id': row['attack_id'],
                        'attack_name': row['attack_name'],
                        'packet_count': int(row['packet_count']),
                        'status': row['status']
                    })
            print(f"Loaded {len(attacks)} attack timestamps from log.")
        except Exception as e:
            print(f"Error loading attack timestamps: {e}")
        
        return attacks
    
    def check_alerts(self, attacks, time_window=10):
        """
        Check if alerts were generated for each attack
        time_window: seconds before and after attack timestamp to look for alerts
        """
        if not self.detector_log or not os.path.exists(self.detector_log):
            print(f"Warning: Detector log file not found: {self.detector_log}")
            return {}
        
        print(f"Checking alerts in {self.detector_log}...")
        
        # Read detector log
        try:
            with open(self.detector_log, 'r') as f:
                log_content = f.read()
        except Exception as e:
            print(f"Error reading detector log: {e}")
            return {}
        
        # Parse alerts - this is a simplified implementation
        # In a real scenario, this would need to be customized for the specific IDS/WAF
        alert_patterns = {
            'sql_injection': re.compile(r'(sql.*injection|union.*select|drop.*table)', re.IGNORECASE),
            'xss': re.compile(r'(xss|cross.*site.*scripting|<script.*>)', re.IGNORECASE),
            'port_scan': re.compile(r'(port.*scan|nmap|syn.*scan)', re.IGNORECASE),
            'brute_force': re.compile(r'(brute.*force|failed.*login.*attempt)', re.IGNORECASE),
            'default': re.compile(r'(alert|attack|malicious|suspicious)', re.IGNORECASE)
        }
        
        # Find all timestamps in log
        # This is a simplified timestamp extraction
        timestamp_pattern = re.compile(
            r'(\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[+-]\d{2}:\d{2})?)'
        )
        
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
            window_start = attack_time - timedelta(seconds=time_window)
            window_end = attack_time + timedelta(seconds=time_window)
            
            # Look for relevant alerts in the time window
            alerts_found = 0
            relevant_alerts = []
            
            # Split log into lines and check each line
            lines = log_content.split('\n')
            for line in lines:
                # Try to extract timestamp from line
                timestamp_match = timestamp_pattern.search(line)
                if timestamp_match:
                    try:
                        log_time = datetime.fromisoformat(timestamp_match.group(1))
                        # Check if log entry is within our time window
                        if window_start <= log_time <= window_end:
                            # Check if this line contains an alert matching the attack
                            # Try to match by attack name first
                            attack_lower = attack_name.lower()
                            matched = False
                            
                            for pattern_name, pattern in alert_patterns.items():
                                if pattern_name in attack_lower or pattern.search(line):
                                    matched = True
                                    break
                            
                            if matched or alert_patterns['default'].search(line):
                                alerts_found += 1
                                relevant_alerts.append(line)
                    except ValueError:
                        continue
            
            results[attack_id] = {
                'status': 'checked',
                'attack_name': attack_name,
                'attack_time': attack_time.isoformat(),
                'window_start': window_start.isoformat(),
                'window_end': window_end.isoformat(),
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
            
            print("\nDetailed Results:")
            for attack_id, result in results.items():
                if result['status'] == 'checked':
                    status = "✓ DETECTED" if result['alerts_found'] > 0 else "✗ NOT DETECTED"
                    print(f"  {attack_id} ({result['attack_name']}): {status} ({result['alerts_found']} alerts)")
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
        timeout=args.timeout
    )
    
    success = test.run_test()
    
    if success:
        print("\n✓ All tests passed!")
        sys.exit(0)
    else:
        print("\n✗ Some tests failed!")
        sys.exit(1)

if __name__ == "__main__":
    main()
