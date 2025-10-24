#include <iostream>
#include <cstring>
#include <ctime>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <net/ethernet.h>
#include <netinet/ip.h>
#include <netinet/ip6.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <unistd.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <sys/ioctl.h>

using namespace std;

// ============ CUSTOM STACK IMPLEMENTATION ============
template <typename T>
class Stack {
private:
    struct Node {
        T data;
        Node* next;
        Node(T val) : data(val), next(nullptr) {}
    };
    Node* top;
    int size;

public:
    Stack() : top(nullptr), size(0) {}
    
    ~Stack() {
        while (!isEmpty()) {
            pop();
        }
    }
    
    void push(T val) {
        Node* newNode = new Node(val);
        newNode->next = top;
        top = newNode;
        size++;
    }
    
    T pop() {
        if (isEmpty()) {
            throw "Stack underflow";
        }
        Node* temp = top;
        T val = top->data;
        top = top->next;
        delete temp;
        size--;
        return val;
    }
    
    T peek() {
        if (isEmpty()) {
            throw "Stack is empty";
        }
        return top->data;
    }
    
    bool isEmpty() {
        return top == nullptr;
    }
    
    int getSize() {
        return size;
    }
};

// ============ CUSTOM QUEUE IMPLEMENTATION ============
template <typename T>
class Queue {
private:
    struct Node {
        T data;
        Node* next;
        Node(T val) : data(val), next(nullptr) {}
    };
    Node* front;
    Node* rear;
    int size;

public:
    Queue() : front(nullptr), rear(nullptr), size(0) {}
    
    ~Queue() {
        while (!isEmpty()) {
            dequeue();
        }
    }
    
    void enqueue(T val) {
        Node* newNode = new Node(val);
        if (isEmpty()) {
            front = rear = newNode;
        } else {
            rear->next = newNode;
            rear = newNode;
        }
        size++;
    }
    
    T dequeue() {
        if (isEmpty()) {
            throw "Queue underflow";
        }
        Node* temp = front;
        T val = front->data;
        front = front->next;
        if (front == nullptr) {
            rear = nullptr;
        }
        delete temp;
        size--;
        return val;
    }
    
    T getFront() {
        if (isEmpty()) {
            throw "Queue is empty";
        }
        return front->data;
    }
    
    bool isEmpty() {
        return front == nullptr;
    }
    
    int getSize() {
        return size;
    }
    
    Node* getFrontNode() {
        return front;
    }
};
// ============ PACKET STRUCTURE ============
struct Packet {
    int id;
    time_t timestamp;
    unsigned char buffer[65536];
    int size;
    char srcIP[INET6_ADDRSTRLEN];
    char destIP[INET6_ADDRSTRLEN];
    int retryCount;
    
    Packet() : id(0), timestamp(0), size(0), retryCount(0) {
        memset(buffer, 0, sizeof(buffer));
        memset(srcIP, 0, sizeof(srcIP));
        memset(destIP, 0, sizeof(destIP));
    }
};

// ============ LAYER PARSING WITH STACK ============
enum LayerType {
    LAYER_ETHERNET,
    LAYER_IPV4,
    LAYER_IPV6,
    LAYER_TCP,
    LAYER_UDP,
    LAYER_UNKNOWN
};

struct Layer {
    LayerType type;
    int offset;
    int length;
    
    Layer(LayerType t, int off, int len) : type(t), offset(off), length(len) {}
};

class PacketDissector {
private:
    Stack<Layer> layerStack;
    
public:
    void dissectPacket(unsigned char* buffer, int size, Packet& pkt) {
        // Clear previous layers
        while (!layerStack.isEmpty()) {
            layerStack.pop();
        }
        
        int offset = 0;
        
        // Parse Ethernet layer
        if (size >= 14) {
            struct ethhdr* eth = (struct ethhdr*)buffer;
            layerStack.push(Layer(LAYER_ETHERNET, offset, 14));
            offset += 14;
            
            unsigned short ethType = ntohs(eth->h_proto);
            
            // Parse IP layer
            if (ethType == ETH_P_IP && size >= offset + 20) {
                struct iphdr* iph = (struct iphdr*)(buffer + offset);
                int ipHeaderLen = iph->ihl * 4;
                layerStack.push(Layer(LAYER_IPV4, offset, ipHeaderLen));
                
                // Extract source and destination IPs
                struct in_addr src, dest;
                src.s_addr = iph->saddr;
                dest.s_addr = iph->daddr;
                inet_ntop(AF_INET, &src, pkt.srcIP, INET_ADDRSTRLEN);
                inet_ntop(AF_INET, &dest, pkt.destIP, INET_ADDRSTRLEN);
                
                offset += ipHeaderLen;
                
                // Parse Transport layer
                if (iph->protocol == IPPROTO_TCP && size >= offset + 20) {
                    struct tcphdr* tcph = (struct tcphdr*)(buffer + offset);
                    int tcpHeaderLen = tcph->doff * 4;
                    layerStack.push(Layer(LAYER_TCP, offset, tcpHeaderLen));
                } else if (iph->protocol == IPPROTO_UDP && size >= offset + 8) {
                    layerStack.push(Layer(LAYER_UDP, offset, 8));
                }
            } else if (ethType == ETH_P_IPV6 && size >= offset + 40) {
                struct ip6_hdr* ip6h = (struct ip6_hdr*)(buffer + offset);
                layerStack.push(Layer(LAYER_IPV6, offset, 40));
                
                // Extract IPv6 addresses
                inet_ntop(AF_INET6, &(ip6h->ip6_src), pkt.srcIP, INET6_ADDRSTRLEN);
                inet_ntop(AF_INET6, &(ip6h->ip6_dst), pkt.destIP, INET6_ADDRSTRLEN);
                
                offset += 40;
                
                // Parse Transport layer for IPv6
                if (ip6h->ip6_nxt == IPPROTO_TCP && size >= offset + 20) {
                    struct tcphdr* tcph = (struct tcphdr*)(buffer + offset);
                    int tcpHeaderLen = tcph->doff * 4;
                    layerStack.push(Layer(LAYER_TCP, offset, tcpHeaderLen));
                } else if (ip6h->ip6_nxt == IPPROTO_UDP && size >= offset + 8) {
                    layerStack.push(Layer(LAYER_UDP, offset, 8));
                }
            }
        }
    }
    
    void displayLayers() {
        cout << "\n=== Packet Layers (Bottom to Top) ===" << endl;
        Stack<Layer> tempStack;
        
        while (!layerStack.isEmpty()) {
            tempStack.push(layerStack.pop());
        }
        
        while (!tempStack.isEmpty()) {
            Layer layer = tempStack.pop();
            layerStack.push(layer);
            
            cout << "Layer: ";
            switch(layer.type) {
                case LAYER_ETHERNET: cout << "Ethernet"; break;
                case LAYER_IPV4: cout << "IPv4"; break;
                case LAYER_IPV6: cout << "IPv6"; break;
                case LAYER_TCP: cout << "TCP"; break;
                case LAYER_UDP: cout << "UDP"; break;
                default: cout << "Unknown"; break;
            }
            cout << " | Offset: " << layer.offset << " | Length: " << layer.length << endl;
        }
    }
};
// ============ PACKET MANAGER ============
class PacketManager {
private:
    Queue<Packet*> packetQueue;
    int nextID;
    
public:
    PacketManager() : nextID(1) {}
    
    ~PacketManager() {
        while (!packetQueue.isEmpty()) {
            Packet* pkt = packetQueue.dequeue();
            delete pkt;
        }
    }
    
    void addPacket(unsigned char* buffer, int size) {
        Packet* pkt = new Packet();
        pkt->id = nextID++;
        pkt->timestamp = time(nullptr);
        pkt->size = size;
        memcpy(pkt->buffer, buffer, size);
        packetQueue.enqueue(pkt);
    }
    
    Packet* getNextPacket() {
        if (!packetQueue.isEmpty()) {
            return packetQueue.dequeue();
        }
        return nullptr;
    }
    
    bool isEmpty() {
        return packetQueue.isEmpty();
    }
    
    int getCount() {
        return packetQueue.getSize();
    }
    
    void displayPackets() {
        if (packetQueue.isEmpty()) {
            cout << "No packets in queue." << endl;
            return;
        }
        
        cout << "\n=== Current Packet Queue ===" << endl;
        cout << "Total packets: " << packetQueue.getSize() << endl;
        
        auto* node = packetQueue.getFrontNode();
        int count = 0;
        while (node != nullptr && count < 10) {
            Packet* pkt = node->data;
            char timeStr[26];
            ctime_r(&pkt->timestamp, timeStr);
            timeStr[24] = '\0';
            
            cout << "ID: " << pkt->id << " | Time: " << timeStr 
                 << " | Size: " << pkt->size << " bytes" << endl;
            cout << "  Src: " << pkt->srcIP << " -> Dest: " << pkt->destIP << endl;
            
            node = node->next;
            count++;
        }
        
        if (packetQueue.getSize() > 10) {
            cout << "... and " << (packetQueue.getSize() - 10) << " more packets" << endl;
        }
    }
};

// ============ PACKET CAPTURE ============
int createRawSocket(const char* interface) {
    int sockfd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (sockfd < 0) {
        cerr << "Error creating raw socket. Run with sudo!" << endl;
        return -1;
    }
    
    // Bind to specific interface
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.ifr_name, interface, IFNAMSIZ - 1);
    
    if (ioctl(sockfd, SIOCGIFINDEX, &ifr) < 0) {
        cerr << "Error getting interface index" << endl;
        close(sockfd);
        return -1;
    }
    
    struct sockaddr_ll sll;
    memset(&sll, 0, sizeof(sll));
    sll.sll_family = AF_PACKET;
    sll.sll_ifindex = ifr.ifr_ifindex;
    sll.sll_protocol = htons(ETH_P_ALL);
    
    if (bind(sockfd, (struct sockaddr*)&sll, sizeof(sll)) < 0) {
        cerr << "Error binding socket" << endl;
        close(sockfd);
        return -1;
    }
    
    cout << "Raw socket created and bound to interface: " << interface << endl;
    return sockfd;
}

void capturePackets(int sockfd, PacketManager& manager, PacketDissector& dissector, int duration) {
    unsigned char buffer[65536];
    time_t startTime = time(nullptr);
    int packetCount = 0;
    
    cout << "\n=== Starting Packet Capture for " << duration << " seconds ===" << endl;
    
    while (time(nullptr) - startTime < duration) {
        int dataSize = recvfrom(sockfd, buffer, 65536, 0, nullptr, nullptr);
        
        if (dataSize > 0) {
            packetCount++;
            manager.addPacket(buffer, dataSize);
            
            // Dissect the packet
            Packet tempPkt;
            dissector.dissectPacket(buffer, dataSize, tempPkt);
            
            if (packetCount % 100 == 0) {
                cout << "Captured " << packetCount << " packets..." << endl;
            }
        }
    }
    
    cout << "Capture complete. Total packets captured: " << packetCount << endl;
}
// ============ FILTERING AND REPLAY ============
class PacketFilter {
private:
    Queue<Packet*> filteredQueue;
    Queue<Packet*> backupQueue;
    
public:
    ~PacketFilter() {
        while (!filteredQueue.isEmpty()) {
            delete filteredQueue.dequeue();
        }
        while (!backupQueue.isEmpty()) {
            delete backupQueue.dequeue();
        }
    }
    
    void filterPackets(PacketManager& manager, const char* srcIP, const char* destIP) {
        cout << "\n=== Filtering Packets ===" << endl;
        cout << "Source IP: " << (srcIP ? srcIP : "ANY") << endl;
        cout << "Destination IP: " << (destIP ? destIP : "ANY") << endl;
        
        int matchCount = 0;
        int oversizedSkipped = 0;
        
        while (!manager.isEmpty()) {
            Packet* pkt = manager.getNextPacket();
            
            // Skip oversized packets if we have too many
            if (pkt->size > 1500 && matchCount > 50) {
                oversizedSkipped++;
                delete pkt;
                continue;
            }
            
            bool srcMatch = (srcIP == nullptr || strlen(pkt->srcIP) == 0 || strcmp(pkt->srcIP, srcIP) == 0);
            bool destMatch = (destIP == nullptr || strlen(pkt->destIP) == 0 || strcmp(pkt->destIP, destIP) == 0);
            
            if (srcMatch && destMatch) {
                filteredQueue.enqueue(pkt);
                matchCount++;
            } else {
                delete pkt;
            }
        }
        
        cout << "Filtered " << matchCount << " matching packets" << endl;
        if (oversizedSkipped > 0) {
            cout << "Skipped " << oversizedSkipped << " oversized packets" << endl;
        }
    }
    
    void displayFilteredPackets() {
        if (filteredQueue.isEmpty()) {
            cout << "No filtered packets." << endl;
            return;
        }
        
        cout << "\n=== Filtered Packets with Estimated Delay ===" << endl;
        
        auto* node = filteredQueue.getFrontNode();
        int count = 0;
        while (node != nullptr && count < 10) {
            Packet* pkt = node->data;
            int delay = pkt->size / 1000; // ms
            
            cout << "ID: " << pkt->id << " | Size: " << pkt->size << " bytes | Delay: " << delay << " ms" << endl;
            cout << "  " << pkt->srcIP << " -> " << pkt->destIP << endl;
            
            node = node->next;
            count++;
        }
        
        if (filteredQueue.getSize() > 10) {
            cout << "... and " << (filteredQueue.getSize() - 10) << " more packets" << endl;
        }
    }
    
    bool replayPacket(int sockfd, Packet* pkt) {
        int sent = sendto(sockfd, pkt->buffer, pkt->size, 0, nullptr, 0);
        
        if (sent < 0) {
            return false;
        }
        return true;
    }
    
    void replayFilteredPackets(int sockfd) {
        cout << "\n=== Replaying Filtered Packets ===" << endl;
        
        int successCount = 0;
        int failCount = 0;
        
        while (!filteredQueue.isEmpty()) {
            Packet* pkt = filteredQueue.dequeue();
            
            bool success = replayPacket(sockfd, pkt);
            
            if (success) {
                successCount++;
                cout << "Packet " << pkt->id << " replayed successfully" << endl;
                delete pkt;
            } else {
                // Move to backup for retry
                if (pkt->retryCount < 2) {
                    pkt->retryCount++;
                    backupQueue.enqueue(pkt);
                    cout << "Packet " << pkt->id << " failed, moved to backup (retry " << pkt->retryCount << "/2)" << endl;
                } else {
                    failCount++;
                    cout << "Packet " << pkt->id << " failed after 2 retries, discarding" << endl;
                    delete pkt;
                }
            }
            
            // Small delay between replays
            usleep(10000); // 10ms
        }
        
        // Retry backup packets
        if (!backupQueue.isEmpty()) {
            cout << "\n=== Retrying Backup Packets ===" << endl;
            while (!backupQueue.isEmpty()) {
                Packet* pkt = backupQueue.dequeue();
                
                // Consider packet size in retry logic
                if (pkt->size > 1500) {
                    cout << "Packet " << pkt->id << " too large for retry, discarding" << endl;
                    delete pkt;
                    continue;
                }
                
                bool success = replayPacket(sockfd, pkt);
                
                if (success) {
                    successCount++;
                    cout << "Packet " << pkt->id << " replayed successfully on retry" << endl;
                } else {
                    failCount++;
                    cout << "Packet " << pkt->id << " failed on retry" << endl;
                }
                
                delete pkt;
                usleep(10000);
            }
        }
        
        cout << "\n=== Replay Summary ===" << endl;
        cout << "Successful: " << successCount << endl;
        cout << "Failed: " << failCount << endl;
    }
};
// ============ MAIN FUNCTION WITH DEMONSTRATION ============
int main() {
    cout << "==================================================" << endl;
    cout << "    Network Packet Monitor - Assignment 2" << endl;
    cout << "==================================================" << endl;
    
    // Check if running as root
    if (geteuid() != 0) {
        cerr << "\nERROR: This program requires root privileges!" << endl;
        cerr << "Please run with: sudo ./network_monitor" << endl;
        return 1;
    }
    
    // Network interface (change if needed)
    const char* interface ="wlp1s0";  // Common: eth0, wlan0, enp0s3, ens33
    
    cout << "\nAssumed network interface: " << interface << endl;
    cout << "If your interface is different, modify the code." << endl;
    
    // Create raw socket
    int sockfd = createRawSocket(interface);
    if (sockfd < 0) {
        cerr << "Failed to create raw socket. Check interface name and root privileges." << endl;
        return 1;
    }
    
    // Initialize components
    PacketManager manager;
    PacketDissector dissector;
    PacketFilter filter;
    
    // TEST CASE 1: Capture packets continuously for 60 seconds
    cout << "\n" << string(50, '=') << endl;
    cout << "TEST CASE 1: Continuous Packet Capture (60 seconds)" << endl;
    cout << string(50, '=') << endl;
    capturePackets(sockfd, manager, dissector, 60);
    
    // Display captured packets
    manager.displayPackets();
    
    // TEST CASE 2: Dissect a sample packet
    cout << "\n" << string(50, '=') << endl;
    cout << "TEST CASE 2: Packet Dissection" << endl;
    cout << string(50, '=') << endl;
    
    if (!manager.isEmpty()) {
        Packet* samplePkt = manager.getNextPacket();
        cout << "\nDissecting Packet ID: " << samplePkt->id << endl;
        dissector.dissectPacket(samplePkt->buffer, samplePkt->size, *samplePkt);
        dissector.displayLayers();
        
        cout << "\nExtracted IP Information:" << endl;
        cout << "Source IP: " << samplePkt->srcIP << endl;
        cout << "Destination IP: " << samplePkt->destIP << endl;
        
        // Put it back for filtering
        PacketManager tempManager;
        tempManager.addPacket(samplePkt->buffer, samplePkt->size);
        while (!manager.isEmpty()) {
            Packet* p = manager.getNextPacket();
            tempManager.addPacket(p->buffer, p->size);
            delete p;
        }
        manager = tempManager;
        delete samplePkt;
    }
    
    // TEST CASE 3: Filter packets by IP
    cout << "\n" << string(50, '=') << endl;
    cout << "TEST CASE 3: Packet Filtering" << endl;
    cout << string(50, '=') << endl;
    
    // Filter for any source/dest (pass nullptr for any IP)
    filter.filterPackets(manager, nullptr, nullptr);
    filter.displayFilteredPackets();
    
    // TEST CASE 4: Replay with error handling
    cout << "\n" << string(50, '=') << endl;
    cout << "TEST CASE 4: Packet Replay with Error Handling" << endl;
    cout << string(50, '=') << endl;
    filter.replayFilteredPackets(sockfd);
    
    // Cleanup
    close(sockfd);
    
    cout << "\n==================================================" << endl;
    cout << "    Demonstration Complete!" << endl;
    cout << "==================================================" << endl;
    
    return 0;

}

