#!/usr/bin/env python3
import argparse
import sys
import os
import time
from datetime import datetime
from scapy.all import rdpcap, sendp, Ether, IP, TCP, UDP

class TrafficSimulator:
    def __init__(self, pcap_file, attack_playbook, interface, rate, timestamp_log):
        self.pcap_file = pcap_file
        self.attack_playbook = attack_playbook
        self.interface = interface
        self.rate = rate  # packets per second
        self.timestamp_log = timestamp_log
        
        # Load background traffic
        print(f"Loading background traffic from {pcap_file}...")
        self.background_packets = self._load_pcap(pcap_file)
        print(f"Loaded {len(self.background_packets)} background packets")
        
        # Load attack playbook
        print(f"Loading attack playbook from {attack_playbook}...")
        self.attacks = self._load_attack_playbook(attack_playbook)
        print(f"Loaded {len(self.attacks)} attack scenarios")
        
        # Initialize timestamp log
        self._init_timestamp_log()
        
    def _load_pcap(self, pcap_file):
        """Load pcap file and return packets"""
        try:
            return rdpcap(pcap_file)
        except Exception as e:
            print(f"Error loading pcap file: {e}")
            sys.exit(1)
    
    def _load_attack_playbook(self, playbook_file):
        """Load attack playbook from YAML or JSON file"""
        import yaml
        try:
            with open(playbook_file, 'r') as f:
                return yaml.safe_load(f)
        except Exception as e:
            print(f"Error loading attack playbook: {e}")
            sys.exit(1)
    
    def _init_timestamp_log(self):
        """Initialize timestamp log file with headers"""
        try:
            with open(self.timestamp_log, 'w') as f:
                f.write("timestamp,attack_id,attack_name,packet_count,status\n")
        except Exception as e:
            print(f"Error initializing timestamp log: {e}")
            sys.exit(1)
    
    def _log_timestamp(self, attack_id, attack_name, packet_count, status):
        """Log timestamp of attack injection"""
        timestamp = datetime.now().isoformat()
        try:
            with open(self.timestamp_log, 'a') as f:
                f.write(f"{timestamp},{attack_id},{attack_name},{packet_count},{status}\n")
        except Exception as e:
            print(f"Error logging timestamp: {e}")
    
    def _build_attack_packet(self, attack_config):
        """Build attack packet based on configuration"""
        # This is a simplified implementation
        # In a real scenario, this would be much more complex
        
        src_ip = attack_config.get('src_ip', '192.168.1.100')
        dst_ip = attack_config.get('dst_ip', '192.168.1.1')
        src_port = attack_config.get('src_port', 54321)
        dst_port = attack_config.get('dst_port', 80)
        protocol = attack_config.get('protocol', 'TCP')
        payload = attack_config.get('payload', '')
        
        # Build basic packet
        eth = Ether()
        
        if protocol == 'TCP':
            ip = IP(src=src_ip, dst=dst_ip)
            tcp = TCP(sport=src_port, dport=dst_port)
            packet = eth/ip/tcp/payload.encode()
        elif protocol == 'UDP':
            ip = IP(src=src_ip, dst=dst_ip)
            udp = UDP(sport=src_port, dport=dst_port)
            packet = eth/ip/udp/payload.encode()
        else:
            # Default to ICMP or just IP
            ip = IP(src=src_ip, dst=dst_ip)
            packet = eth/ip/payload.encode()
        
        return packet
    
    def _inject_attack(self, attack):
        """Inject a single attack"""
        attack_id = attack.get('id', 'unknown')
        attack_name = attack.get('name', 'unknown')
        packets = attack.get('packets', [])
        
        print(f"Injecting attack: {attack_id} - {attack_name}")
        
        # Build and send attack packets
        packet_count = 0
        try:
            for pkt_config in packets:
                pkt = self._build_attack_packet(pkt_config)
                sendp(pkt, iface=self.interface, verbose=0)
                packet_count += 1
                
                # Add small delay between packets if needed
                if 'delay' in pkt_config:
                    time.sleep(pkt_config['delay'])
            
            # Log successful injection
            self._log_timestamp(attack_id, attack_name, packet_count, 'success')
            print(f"Successfully injected {packet_count} packets for attack {attack_id}")
            
        except Exception as e:
            # Log failed injection
            self._log_timestamp(attack_id, attack_name, packet_count, 'failed')
            print(f"Error injecting attack {attack_id}: {e}")
    
    def run(self):
        """Main run method - send background traffic and inject attacks"""
        if not self.background_packets and not self.attacks:
            print("No packets to send. Exiting.")
            return
        
        print(f"Starting traffic simulation on interface {self.interface}")
        print(f"Playback rate: {self.rate} packets/second")
        
        # Calculate delay between packets
        inter_packet_delay = 1.0 / self.rate if self.rate > 0 else 0
        
        # Track attack injection times
        attack_injection_times = {}
        for attack in self.attacks:
            injection_time = attack.get('injection_time', 0)  # seconds from start
            attack_injection_times[injection_time] = attack
        
        start_time = time.time()
        packet_index = 0
        attack_index = 0
        
        # Sort injection times
        sorted_injection_times = sorted(attack_injection_times.keys())
        
        try:
            while True:
                current_time = time.time() - start_time
                
                # Check if we need to inject any attacks at this time
                while (attack_index < len(sorted_injection_times) and 
                       sorted_injection_times[attack_index] <= current_time):
                    self._inject_attack(attack_injection_times[sorted_injection_times[attack_index]])
                    attack_index += 1
                
                # Send background packet if available
                if self.background_packets and packet_index < len(self.background_packets):
                    pkt = self.background_packets[packet_index]
                    sendp(pkt, iface=self.interface, verbose=0)
                    packet_index += 1
                    
                    # Wait for next packet
                    time.sleep(inter_packet_delay)
                else:
                    # No more background packets, just wait a bit
                    time.sleep(0.1)
                
                # Check if we're done
                if (packet_index >= len(self.background_packets) and 
                    attack_index >= len(sorted_injection_times)):
                    print("All packets sent and attacks injected. Exiting.")
                    break
                
        except KeyboardInterrupt:
            print("\nSimulation interrupted by user.")
        finally:
            print(f"Sent {packet_index} background packets")
            print(f"Injected {attack_index} attacks")

def main():
    parser = argparse.ArgumentParser(description='Traffic Simulator for IDS/WAF Testing')
    parser.add_argument('--pcap', required=True, help='Background traffic pcap file')
    parser.add_argument('--playbook', required=True, help='Attack playbook YAML file')
    parser.add_argument('--interface', required=True, help='Network interface to send traffic')
    parser.add_argument('--rate', type=float, default=100.0, help='Packets per second (default: 100)')
    parser.add_argument('--log', required=True, help='Timestamp log file for attack injections')
    
    args = parser.parse_args()
    
    # Validate inputs
    if not os.path.exists(args.pcap):
        print(f"Error: Pcap file not found: {args.pcap}")
        sys.exit(1)
    
    if not os.path.exists(args.playbook):
        print(f"Error: Attack playbook file not found: {args.playbook}")
        sys.exit(1)
    
    # Create simulator and run
    simulator = TrafficSimulator(
        pcap_file=args.pcap,
        attack_playbook=args.playbook,
        interface=args.interface,
        rate=args.rate,
        timestamp_log=args.log
    )
    
    simulator.run()

if __name__ == "__main__":
    main()
