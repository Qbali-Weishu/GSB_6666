#!/usr/bin/env python3
import argparse
import sys
import os
import time
import signal
import hashlib
from datetime import datetime
from scapy.all import rdpcap, sendp, Ether, IP, TCP, UDP, ICMP

class TrafficSimulator:
    def __init__(self, pcap_file, attack_playbook, interface, rate, timestamp_log, 
                 use_original_timing=False, timeout=None, enable_tcp_handshake=True):
        self.pcap_file = pcap_file
        self.attack_playbook = attack_playbook
        self.interface = interface
        self.rate = rate  # packets per second
        self.timestamp_log = timestamp_log
        self.use_original_timing = use_original_timing
        self.timeout = timeout
        self.enable_tcp_handshake = enable_tcp_handshake
        
        # Signal handling
        self.running = True
        self._setup_signal_handlers()
        
        # TCP connection tracking
        self.tcp_connections = {}
        
        # Load and validate files
        print(f"Validating pcap file: {pcap_file}...")
        if not self._validate_file(pcap_file, file_type='pcap'):
            print(f"Error: Pcap file validation failed: {pcap_file}")
            sys.exit(1)
        
        print(f"Validating attack playbook: {attack_playbook}...")
        if not self._validate_file(attack_playbook, file_type='yaml'):
            print(f"Error: Attack playbook validation failed: {attack_playbook}")
            sys.exit(1)
        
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
    
    def _setup_signal_handlers(self):
        """Setup signal handlers for graceful shutdown"""
        def signal_handler(signum, frame):
            print(f"\nReceived signal {signum}. Stopping simulation...")
            self.running = False
        
        # Handle common signals
        signal.signal(signal.SIGINT, signal_handler)  # Ctrl+C
        signal.signal(signal.SIGTERM, signal_handler)  # Termination signal
        signal.signal(signal.SIGHUP, signal_handler)   # Hangup
    
    def _validate_file(self, file_path, file_type='pcap'):
        """Validate file existence and compute checksum"""
        if not os.path.exists(file_path):
            print(f"Error: File not found: {file_path}")
            return False
        
        if not os.path.isfile(file_path):
            print(f"Error: Not a file: {file_path}")
            return False
        
        # Compute MD5 checksum for file validation
        try:
            with open(file_path, 'rb') as f:
                file_hash = hashlib.md5()
                chunk = f.read(8192)
                while chunk:
                    file_hash.update(chunk)
                    chunk = f.read(8192)
                checksum = file_hash.hexdigest()
                print(f"File checksum (MD5): {checksum}")
        except Exception as e:
            print(f"Warning: Could not compute file checksum: {e}")
        
        # Basic validation based on file type
        if file_type == 'pcap':
            # Check file signature for pcap files
            try:
                with open(file_path, 'rb') as f:
                    magic = f.read(4)
                    # Pcap files start with magic numbers:
                    # 0xd4c3b2a1 (little-endian) or 0xa1b2c3d4 (big-endian)
                    # Pcapng files start with 0x0a0d0d0a
                    valid_magics = [
                        b'\xd4\xc3\xb2\xa1',  # pcap little-endian
                        b'\xa1\xb2\xc3\xd4',  # pcap big-endian
                        b'\x0a\x0d\x0d\x0a'   # pcapng
                    ]
                    if magic not in valid_magics:
                        print(f"Warning: File may not be a valid pcap file (magic: {magic.hex()})")
            except Exception as e:
                print(f"Warning: Could not validate pcap file format: {e}")
        
        elif file_type == 'yaml':
            # Basic YAML validation
            try:
                import yaml
                with open(file_path, 'r') as f:
                    yaml.safe_load(f)
            except Exception as e:
                print(f"Error: Invalid YAML format: {e}")
                return False
        
        return True
    
    def _load_pcap(self, pcap_file):
        """Load pcap file and return packets with original timestamps"""
        try:
            packets = rdpcap(pcap_file)
            # Store original timestamps for each packet
            self.packet_timestamps = []
            if packets:
                first_time = packets[0].time
                for pkt in packets:
                    self.packet_timestamps.append(float(pkt.time - first_time))
            return packets
        except Exception as e:
            print(f"Error loading pcap file: {e}")
            sys.exit(1)
    
    def _load_attack_playbook(self, playbook_file):
        """Load attack playbook from YAML or JSON file"""
        import yaml
        try:
            with open(playbook_file, 'r') as f:
                attacks = yaml.safe_load(f)
                # Validate attack structure
                for i, attack in enumerate(attacks):
                    if 'id' not in attack:
                        attack['id'] = f"attack_{i:03d}"
                    if 'name' not in attack:
                        attack['name'] = f"Unknown Attack {i}"
                    if 'injection_time' not in attack:
                        attack['injection_time'] = 0  # Default to start
                return attacks
        except Exception as e:
            print(f"Error loading attack playbook: {e}")
            sys.exit(1)
    
    def _init_timestamp_log(self):
        """Initialize timestamp log file with headers"""
        try:
            # Clear old log file if exists
            if os.path.exists(self.timestamp_log):
                print(f"Clearing old timestamp log: {self.timestamp_log}")
                os.remove(self.timestamp_log)
            
            with open(self.timestamp_log, 'w') as f:
                f.write("timestamp,attack_id,attack_name,packet_count,status,checksum\n")
        except Exception as e:
            print(f"Error initializing timestamp log: {e}")
            sys.exit(1)
    
    def _log_timestamp(self, attack_id, attack_name, packet_count, status, checksum=""):
        """Log timestamp of attack injection"""
        timestamp = datetime.now().isoformat()
        try:
            with open(self.timestamp_log, 'a') as f:
                f.write(f"{timestamp},{attack_id},{attack_name},{packet_count},{status},{checksum}\n")
        except Exception as e:
            print(f"Error logging timestamp: {e}")
    
    def _compute_packet_checksum(self, pkt):
        """Compute checksum for packet validation"""
        try:
            # Convert packet to bytes and compute MD5
            pkt_bytes = bytes(pkt)
            return hashlib.md5(pkt_bytes).hexdigest()
        except Exception:
            return ""
    
    def _build_tcp_handshake(self, src_ip, dst_ip, src_port, dst_port, ttl=64):
        """Build TCP 3-way handshake packets"""
        # Generate initial sequence numbers
        import random
        isn_client = random.randint(0, 2**32 - 1)
        isn_server = random.randint(0, 2**32 - 1)
        
        # SYN packet (client -> server)
        syn = IP(src=src_ip, dst=dst_ip, ttl=ttl)/TCP(
            sport=src_port, 
            dport=dst_port, 
            flags='S', 
            seq=isn_client,
            window=65535
        )
        
        # SYN-ACK packet (server -> client)
        syn_ack = IP(src=dst_ip, dst=src_ip, ttl=ttl)/TCP(
            sport=dst_port, 
            dport=src_port, 
            flags='SA', 
            seq=isn_server,
            ack=isn_client + 1,
            window=65535
        )
        
        # ACK packet (client -> server)
        ack = IP(src=src_ip, dst=dst_ip, ttl=ttl)/TCP(
            sport=src_port, 
            dport=dst_port, 
            flags='A', 
            seq=isn_client + 1,
            ack=isn_server + 1,
            window=65535
        )
        
        # Store connection state
        conn_key = (src_ip, src_port, dst_ip, dst_port)
        self.tcp_connections[conn_key] = {
            'client_seq': isn_client + 1,
            'server_seq': isn_server + 1,
            'client_window': 65535,
            'server_window': 65535
        }
        
        return [syn, syn_ack, ack]
    
    def _build_tcp_data_packet(self, src_ip, dst_ip, src_port, dst_port, payload, ttl=64, flags='PA'):
        """Build TCP data packet with proper sequence numbers"""
        conn_key = (src_ip, src_port, dst_ip, dst_port)
        
        if conn_key not in self.tcp_connections:
            # No existing connection, create one with default seq
            import random
            self.tcp_connections[conn_key] = {
                'client_seq': random.randint(0, 2**32 - 1),
                'server_seq': random.randint(0, 2**32 - 1),
                'client_window': 65535,
                'server_window': 65535
            }
        
        conn = self.tcp_connections[conn_key]
        seq = conn['client_seq']
        ack = conn['server_seq']
        
        # Build packet
        ip = IP(src=src_ip, dst=dst_ip, ttl=ttl)
        tcp = TCP(
            sport=src_port, 
            dport=dst_port, 
            flags=flags, 
            seq=seq,
            ack=ack,
            window=conn['client_window']
        )
        
        packet = ip/tcp/payload.encode() if payload else ip/tcp
        
        # Update sequence number
        payload_len = len(payload) if payload else 0
        conn['client_seq'] = (seq + payload_len) & 0xFFFFFFFF
        
        return packet
    
    def _build_tcp_fin_handshake(self, src_ip, dst_ip, src_port, dst_port, ttl=64):
        """Build TCP FIN handshake for graceful connection close"""
        conn_key = (src_ip, src_port, dst_ip, dst_port)
        
        if conn_key not in self.tcp_connections:
            return []
        
        conn = self.tcp_connections[conn_key]
        
        # FIN packet (client -> server)
        fin = IP(src=src_ip, dst=dst_ip, ttl=ttl)/TCP(
            sport=src_port, 
            dport=dst_port, 
            flags='FA', 
            seq=conn['client_seq'],
            ack=conn['server_seq'],
            window=conn['client_window']
        )
        
        # FIN-ACK packet (server -> client)
        fin_ack = IP(src=dst_ip, dst=src_ip, ttl=ttl)/TCP(
            sport=dst_port, 
            dport=src_port, 
            flags='FA', 
            seq=conn['server_seq'],
            ack=conn['client_seq'] + 1,
            window=conn['server_window']
        )
        
        # Final ACK (client -> server)
        final_ack = IP(src=src_ip, dst=dst_ip, ttl=ttl)/TCP(
            sport=src_port, 
            dport=dst_port, 
            flags='A', 
            seq=conn['client_seq'] + 1,
            ack=conn['server_seq'] + 1,
            window=conn['client_window']
        )
        
        # Remove connection from tracking
        del self.tcp_connections[conn_key]
        
        return [fin, fin_ack, final_ack]
    
    def _build_attack_packet(self, attack_config, perform_handshake=True):
        """Build attack packet with proper TCP handshake, sequence numbers, and checksums"""
        src_ip = attack_config.get('src_ip', '192.168.1.100')
        dst_ip = attack_config.get('dst_ip', '192.168.1.1')
        src_port = attack_config.get('src_port', 54321)
        dst_port = attack_config.get('dst_port', 80)
        protocol = attack_config.get('protocol', 'TCP')
        payload = attack_config.get('payload', '')
        ttl = attack_config.get('ttl', 64)
        tcp_flags = attack_config.get('tcp_flags', 'PA')  # PSH+ACK by default
        
        packets = []
        
        if protocol == 'TCP':
            # Check if we need to perform TCP handshake
            if perform_handshake and self.enable_tcp_handshake:
                # Build 3-way handshake
                handshake_packets = self._build_tcp_handshake(
                    src_ip, dst_ip, src_port, dst_port, ttl
                )
                packets.extend(handshake_packets)
            
            # Build data packet
            data_pkt = self._build_tcp_data_packet(
                src_ip, dst_ip, src_port, dst_port, payload, ttl, tcp_flags
            )
            packets.append(data_pkt)
            
            # Optionally add FIN handshake
            if attack_config.get('close_connection', True) and perform_handshake and self.enable_tcp_handshake:
                fin_packets = self._build_tcp_fin_handshake(
                    src_ip, dst_ip, src_port, dst_port, ttl
                )
                packets.extend(fin_packets)
            
        elif protocol == 'UDP':
            # UDP is connectionless, no handshake needed
            ip = IP(src=src_ip, dst=dst_ip, ttl=ttl)
            udp = UDP(sport=src_port, dport=dst_port)
            packet = ip/udp/payload.encode() if payload else ip/udp
            packets.append(packet)
            
        elif protocol == 'ICMP':
            # ICMP packets
            ip = IP(src=src_ip, dst=dst_ip, ttl=ttl)
            icmp_type = attack_config.get('icmp_type', 8)  # Echo request by default
            icmp_code = attack_config.get('icmp_code', 0)
            icmp = ICMP(type=icmp_type, code=icmp_code)
            packet = ip/icmp/payload.encode() if payload else ip/icmp
            packets.append(packet)
        
        # Calculate checksums for all packets (Scapy does this automatically when building)
        # But we can explicitly recompute them to be sure
        for i, pkt in enumerate(packets):
            # Scapy automatically computes checksums when the packet is built
            # But we can force recomputation if needed
            if 'IP' in pkt:
                del pkt[IP].chksum
            if 'TCP' in pkt:
                del pkt[TCP].chksum
            if 'UDP' in pkt:
                del pkt[UDP].chksum
            # Re-build the packet to recompute checksums
            packets[i] = pkt.__class__(bytes(pkt))
        
        return packets
    
    def _inject_attack(self, attack):
        """Inject a single attack with proper TCP handling"""
        attack_id = attack.get('id', 'unknown')
        attack_name = attack.get('name', 'unknown')
        packets = attack.get('packets', [])
        perform_handshake = attack.get('perform_tcp_handshake', True)
        
        print(f"Injecting attack: {attack_id} - {attack_name}")
        
        # Build and send attack packets
        packet_count = 0
        all_checksums = []
        
        try:
            for pkt_config in packets:
                built_packets = self._build_attack_packet(pkt_config, perform_handshake)
                
                for pkt in built_packets:
                    # Wrap in Ethernet layer if not present
                    if 'Ether' not in pkt:
                        pkt = Ether()/pkt
                    
                    # Compute checksum for logging
                    checksum = self._compute_packet_checksum(pkt)
                    all_checksums.append(checksum)
                    
                    sendp(pkt, iface=self.interface, verbose=0)
                    packet_count += 1
                    
                    # Add small delay between packets if needed
                    if 'delay' in pkt_config:
                        time.sleep(pkt_config['delay'])
            
            # Compute combined checksum for all packets
            combined_checksum = hashlib.md5(','.join(all_checksums).encode()).hexdigest() if all_checksums else ""
            
            # Log successful injection
            self._log_timestamp(attack_id, attack_name, packet_count, 'success', combined_checksum)
            print(f"Successfully injected {packet_count} packets for attack {attack_id}")
            print(f"  Packet checksums: {len(all_checksums)} packets, combined: {combined_checksum[:16]}...")
            
        except Exception as e:
            # Log failed injection
            combined_checksum = hashlib.md5(','.join(all_checksums).encode()).hexdigest() if all_checksums else ""
            self._log_timestamp(attack_id, attack_name, packet_count, 'failed', combined_checksum)
            print(f"Error injecting attack {attack_id}: {e}")
    
    def run(self):
        """Main run method - send background traffic and inject attacks"""
        if not self.background_packets and not self.attacks:
            print("No packets to send. Exiting.")
            return
        
        print(f"Starting traffic simulation on interface {self.interface}")
        
        if self.use_original_timing and self.packet_timestamps:
            print("Playback mode: Using original pcap timing")
        else:
            print(f"Playback mode: Fixed rate ({self.rate} packets/second)")
        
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
        
        # For original timing mode
        last_packet_time = 0
        
        # Set up timeout
        start_time_timeout = time.time()
        
        try:
            while self.running:
                current_time = time.time() - start_time
                
                # Check for timeout
                if self.timeout and (time.time() - start_time_timeout) > self.timeout:
                    print(f"\nTimeout reached ({self.timeout} seconds). Stopping simulation...")
                    break
                
                # Check if we need to inject any attacks at this time
                while (attack_index < len(sorted_injection_times) and 
                       sorted_injection_times[attack_index] <= current_time):
                    self._inject_attack(attack_injection_times[sorted_injection_times[attack_index]])
                    attack_index += 1
                
                # Send background packet if available
                if self.background_packets and packet_index < len(self.background_packets):
                    pkt = self.background_packets[packet_index]
                    
                    # Calculate delay based on timing mode
                    if self.use_original_timing and self.packet_timestamps:
                        # Use original timing from pcap
                        if packet_index > 0:
                            current_original_time = self.packet_timestamps[packet_index]
                            previous_original_time = self.packet_timestamps[packet_index - 1]
                            original_delay = current_original_time - previous_original_time
                            
                            # Adjust for actual elapsed time
                            actual_elapsed = time.time() - start_time
                            target_elapsed = current_original_time
                            
                            if target_elapsed > actual_elapsed:
                                time.sleep(target_elapsed - actual_elapsed)
                    else:
                        # Fixed rate mode
                        inter_packet_delay = 1.0 / self.rate if self.rate > 0 else 0
                        time.sleep(inter_packet_delay)
                    
                    sendp(pkt, iface=self.interface, verbose=0)
                    packet_index += 1
                    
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
            print(f"\n=== Simulation Summary ===")
            print(f"Sent {packet_index} background packets")
            print(f"Injected {attack_index} attacks")
            print(f"Active TCP connections: {len(self.tcp_connections)}")

def main():
    parser = argparse.ArgumentParser(description='Traffic Simulator for IDS/WAF Testing')
    parser.add_argument('--pcap', required=True, help='Background traffic pcap file')
    parser.add_argument('--playbook', required=True, help='Attack playbook YAML file')
    parser.add_argument('--interface', required=True, help='Network interface to send traffic')
    parser.add_argument('--rate', type=float, default=100.0, help='Packets per second (default: 100)')
    parser.add_argument('--log', required=True, help='Timestamp log file for attack injections')
    parser.add_argument('--use-original-timing', action='store_true', 
                        help='Use original timing from pcap file instead of fixed rate')
    parser.add_argument('--timeout', type=int, default=None, 
                        help='Timeout in seconds for the simulation')
    parser.add_argument('--no-tcp-handshake', action='store_true', 
                        help='Disable automatic TCP 3-way handshake for attack packets')
    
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
        timestamp_log=args.log,
        use_original_timing=args.use_original_timing,
        timeout=args.timeout,
        enable_tcp_handshake=not args.no_tcp_handshake
    )
    
    simulator.run()

if __name__ == "__main__":
    main()
