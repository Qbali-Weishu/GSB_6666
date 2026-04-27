#!/usr/bin/env python3
import argparse
import sys
import os
import time
import signal
import hashlib
import threading
import heapq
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
        
        # TCP connection tracking (for client-side only)
        self.tcp_connections = {}
        
        # Attack injection scheduling
        self.attack_scheduler = None
        self.attack_injector_thread = None
        
        # Load and validate files
        self.background_packets = []
        self.packet_timestamps = []
        self.has_background_traffic = False
        
        # Check if pcap is provided and valid
        if pcap_file and pcap_file.lower() not in ['none', 'null', '']:
            if os.path.exists(pcap_file) and os.path.isfile(pcap_file):
                print(f"Validating pcap file: {pcap_file}...")
                if self._validate_file(pcap_file, file_type='pcap'):
                    print(f"Loading background traffic from {pcap_file}...")
                    self.background_packets = self._load_pcap(pcap_file)
                    self.has_background_traffic = True
                    print(f"Loaded {len(self.background_packets)} background packets")
                else:
                    print(f"Warning: Pcap file validation failed, will run without background traffic")
            else:
                print(f"Warning: Pcap file not found: {pcap_file}, will run without background traffic")
        else:
            print("No background traffic specified, will only send attack traffic")
        
        # Load attack playbook (required)
        print(f"Validating attack playbook: {attack_playbook}...")
        if not self._validate_file(attack_playbook, file_type='yaml'):
            print(f"Error: Attack playbook validation failed: {attack_playbook}")
            sys.exit(1)
        
        print(f"Loading attack playbook from {attack_playbook}...")
        self.attacks = self._load_attack_playbook(attack_playbook)
        print(f"Loaded {len(self.attacks)} attack scenarios")
        
        # Initialize timestamp log
        self._init_timestamp_log()
        
        # Prepare attack scheduler
        self._prepare_attack_scheduler()
    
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
                print(f"File size: {os.path.getsize(file_path)} bytes")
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
            return []
    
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
    
    def _prepare_attack_scheduler(self):
        """Prepare the attack scheduler using a priority queue"""
        # Use a heap to schedule attacks by injection time
        self.attack_heap = []
        for attack in self.attacks:
            injection_time = attack.get('injection_time', 0)
            # Push (injection_time, attack) tuple into heap
            heapq.heappush(self.attack_heap, (injection_time, attack))
        
        print(f"Scheduled {len(self.attacks)} attacks for injection")
    
    def _build_tcp_syn_packet(self, src_ip, dst_ip, src_port, dst_port, ttl=64):
        """Build TCP SYN packet (client -> server)"""
        import random
        isn_client = random.randint(0, 2**32 - 1)
        
        # SYN packet (client -> server)
        syn = IP(src=src_ip, dst=dst_ip, ttl=ttl)/TCP(
            sport=src_port, 
            dport=dst_port, 
            flags='S', 
            seq=isn_client,
            window=65535
        )
        
        # Store connection state (we only track client-side)
        conn_key = (src_ip, src_port, dst_ip, dst_port)
        self.tcp_connections[conn_key] = {
            'client_seq': isn_client,
            'client_window': 65535
        }
        
        return syn
    
    def _build_tcp_ack_packet(self, src_ip, dst_ip, src_port, dst_port, ttl=64, ack_num=0):
        """Build TCP ACK packet (client -> server)"""
        conn_key = (src_ip, src_port, dst_ip, dst_port)
        
        if conn_key not in self.tcp_connections:
            import random
            self.tcp_connections[conn_key] = {
                'client_seq': random.randint(0, 2**32 - 1),
                'client_window': 65535
            }
        
        conn = self.tcp_connections[conn_key]
        
        # ACK packet (client -> server)
        ack = IP(src=src_ip, dst=dst_ip, ttl=ttl)/TCP(
            sport=src_port, 
            dport=dst_port, 
            flags='A', 
            seq=conn['client_seq'],
            ack=ack_num,
            window=conn['client_window']
        )
        
        return ack
    
    def _build_tcp_data_packet(self, src_ip, dst_ip, src_port, dst_port, payload, ttl=64, flags='PA', ack_num=0):
        """Build TCP data packet with proper sequence numbers (client -> server)"""
        conn_key = (src_ip, src_port, dst_ip, dst_port)
        
        if conn_key not in self.tcp_connections:
            import random
            self.tcp_connections[conn_key] = {
                'client_seq': random.randint(0, 2**32 - 1),
                'client_window': 65535
            }
        
        conn = self.tcp_connections[conn_key]
        seq = conn['client_seq']
        
        # Build packet
        ip = IP(src=src_ip, dst=dst_ip, ttl=ttl)
        tcp = TCP(
            sport=src_port, 
            dport=dst_port, 
            flags=flags, 
            seq=seq,
            ack=ack_num,
            window=conn['client_window']
        )
        
        packet = ip/tcp/payload.encode() if payload else ip/tcp
        
        # Update sequence number
        payload_len = len(payload) if payload else 0
        # If PSH flag is set, or it's a data packet, increment seq
        if 'P' in flags or payload:
            conn['client_seq'] = (seq + max(payload_len, 1)) & 0xFFFFFFFF
        
        return packet
    
    def _build_tcp_fin_packet(self, src_ip, dst_ip, src_port, dst_port, ttl=64, ack_num=0):
        """Build TCP FIN packet for graceful connection close (client -> server)"""
        conn_key = (src_ip, src_port, dst_ip, dst_port)
        
        if conn_key not in self.tcp_connections:
            import random
            self.tcp_connections[conn_key] = {
                'client_seq': random.randint(0, 2**32 - 1),
                'client_window': 65535
            }
        
        conn = self.tcp_connections[conn_key]
        
        # FIN packet (client -> server)
        fin = IP(src=src_ip, dst=dst_ip, ttl=ttl)/TCP(
            sport=src_port, 
            dport=dst_port, 
            flags='FA', 
            seq=conn['client_seq'],
            ack=ack_num,
            window=conn['client_window']
        )
        
        # Increment sequence for FIN
        conn['client_seq'] = (conn['client_seq'] + 1) & 0xFFFFFFFF
        
        # Remove connection from tracking (we don't track server responses)
        if conn_key in self.tcp_connections:
            del self.tcp_connections[conn_key]
        
        return fin
    
    def _build_attack_packet(self, attack_config):
        """Build attack packets (client-side only, no server response forgery)"""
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
            # Only send client-side packets
            # We don't forge server responses (SYN-ACK, etc.)
            # Let the real target server respond
            
            if self.enable_tcp_handshake:
                # Send SYN (client -> server)
                syn_pkt = self._build_tcp_syn_packet(
                    src_ip, dst_ip, src_port, dst_port, ttl
                )
                packets.append(syn_pkt)
                
                # Note: In reality, we would wait for SYN-ACK from server
                # But since we're just injecting packets, we proceed
                # The ACK would be sent after receiving SYN-ACK, but we can't know the ack_num
                # For testing purposes, we'll just send the data packet with PSH+ACK
                # (assuming the handshake completed)
            
            # Build data packet
            # We use ack_num=0 since we don't know the server's sequence number
            # In a real connection, this would be the server's ISN + 1
            data_pkt = self._build_tcp_data_packet(
                src_ip, dst_ip, src_port, dst_port, payload, ttl, tcp_flags, ack_num=0
            )
            packets.append(data_pkt)
            
            # Optionally add FIN
            if attack_config.get('close_connection', True) and self.enable_tcp_handshake:
                fin_pkt = self._build_tcp_fin_packet(
                    src_ip, dst_ip, src_port, dst_port, ttl, ack_num=0
                )
                packets.append(fin_pkt)
            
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
        
        # Calculate checksums for all packets
        for i, pkt in enumerate(packets):
            # Scapy automatically computes checksums when building
            # But we can explicitly delete and rebuild to ensure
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
        """Inject a single attack (thread-safe)"""
        attack_id = attack.get('id', 'unknown')
        attack_name = attack.get('name', 'unknown')
        packets = attack.get('packets', [])
        
        print(f"Injecting attack: {attack_id} - {attack_name}")
        
        # Build and send attack packets
        packet_count = 0
        all_checksums = []
        
        try:
            for pkt_config in packets:
                built_packets = self._build_attack_packet(pkt_config)
                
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
    
    def _attack_injector_loop(self):
        """Attack injector thread loop - high precision timing"""
        start_time = time.time()
        
        while self.running:
            current_time = time.time() - start_time
            
            # Check if there are attacks to inject
            while self.attack_heap:
                # Peek at the next attack
                next_injection_time, next_attack = self.attack_heap[0]
                
                if next_injection_time <= current_time:
                    # Time to inject this attack
                    heapq.heappop(self.attack_heap)
                    self._inject_attack(next_attack)
                else:
                    # Not time yet, wait a bit
                    time_to_wait = next_injection_time - current_time
                    # Use short sleep for high precision
                    if time_to_wait > 0.01:
                        time.sleep(min(time_to_wait * 0.5, 0.01))
                    else:
                        # Busy wait for very short intervals for better precision
                        while time.time() - start_time < next_injection_time:
                            pass
                    break
            
            # Check if all attacks are injected
            if not self.attack_heap:
                print("All attacks injected. Attack injector thread exiting.")
                break
            
            # Small sleep to prevent CPU hogging
            time.sleep(0.001)
    
    def start_attack_injector(self):
        """Start the attack injector thread"""
        if self.attack_injector_thread and self.attack_injector_thread.is_alive():
            print("Attack injector thread already running.")
            return
        
        print("Starting attack injector thread...")
        self.attack_injector_thread = threading.Thread(target=self._attack_injector_loop, daemon=True)
        self.attack_injector_thread.start()
    
    def run(self):
        """Main run method"""
        print(f"Starting traffic simulation on interface {self.interface}")
        print(f"TCP handshake enabled: {self.enable_tcp_handshake}")
        
        if self.has_background_traffic:
            if self.use_original_timing and self.packet_timestamps:
                print("Playback mode: Using original pcap timing")
            else:
                print(f"Playback mode: Fixed rate ({self.rate} packets/second)")
        else:
            print("Playback mode: Attack-only mode (no background traffic)")
        
        # Start attack injector thread
        self.start_attack_injector()
        
        start_time = time.time()
        packet_index = 0
        
        # Set up timeout
        start_time_timeout = time.time()
        
        try:
            while self.running:
                # Check for timeout
                if self.timeout and (time.time() - start_time_timeout) > self.timeout:
                    print(f"\nTimeout reached ({self.timeout} seconds). Stopping simulation...")
                    break
                
                # Send background packet if available
                if self.has_background_traffic and packet_index < len(self.background_packets):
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
                    # No more background packets, or attack-only mode
                    # Just wait for attack injector to finish
                    if not self.attack_heap:
                        print("All packets sent and attacks injected. Exiting.")
                        break
                    
                    # Wait a bit before checking again
                    time.sleep(0.1)
                
                # Check if we're done with background traffic
                if self.has_background_traffic and packet_index >= len(self.background_packets):
                    print("All background packets sent. Waiting for remaining attacks...")
                    # Continue loop to wait for attacks
                    self.has_background_traffic = False
                
        except KeyboardInterrupt:
            print("\nSimulation interrupted by user.")
        finally:
            # Wait for attack injector to finish (if still running)
            if self.attack_injector_thread and self.attack_injector_thread.is_alive():
                print("Waiting for attack injector to finish...")
                self.attack_injector_thread.join(timeout=2)
            
            print(f"\n=== Simulation Summary ===")
            print(f"Sent {packet_index} background packets")
            print(f"Active TCP connections tracked: {len(self.tcp_connections)}")

def main():
    parser = argparse.ArgumentParser(description='Traffic Simulator for IDS/WAF Testing')
    parser.add_argument('--pcap', default='', help='Background traffic pcap file (optional, use "none" to skip)')
    parser.add_argument('--playbook', required=True, help='Attack playbook YAML file')
    parser.add_argument('--interface', required=True, help='Network interface to send traffic')
    parser.add_argument('--rate', type=float, default=100.0, help='Packets per second (default: 100)')
    parser.add_argument('--log', required=True, help='Timestamp log file for attack injections')
    parser.add_argument('--use-original-timing', action='store_true', 
                        help='Use original timing from pcap file instead of fixed rate')
    parser.add_argument('--timeout', type=int, default=None, 
                        help='Timeout in seconds for the simulation')
    parser.add_argument('--no-tcp-handshake', action='store_true', 
                        help='Disable automatic TCP handshake for attack packets')
    
    args = parser.parse_args()
    
    # Validate inputs
    # pcap is now optional
    # if args.pcap and args.pcap.lower() not in ['none', 'null', '']:
    #     if not os.path.exists(args.pcap):
    #         print(f"Warning: Pcap file not found: {args.pcap}, will run without background traffic")
    
    if not os.path.exists(args.playbook):
        print(f"Error: Attack playbook not found: {args.playbook}")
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
