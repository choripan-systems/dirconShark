# dirconShark

**dirconShark** is a simple tool for dissecting WahooFitness Direct Connect (DIRCON) messages stored in a pcap file. 

The output format is simliar to the one used by the popular **tcpdump** or **tshark** tools:

```
    +---------------------------------- pcap packet number
    |    +----------------------------- relative timestamp in seconds
    |    |      +---------------------- message length in bytes
    |    |      |     +---------------- source device
    |    |      |     |        +------- destination device
    |    |      |     |        |
    v    v      v     v        v
   14 0.022054 23: client -> server
   msgType: Write Characteristic (0x04)
   seqNum: 4
   dataLen: 17
   chr: 00002ad9-0000-1000-8000-00805f9b34fb (Fitness Machine Control Point)
   opCode: 0x07 (Start or Resume)
```

## Building the tool

**dirconShark** is written in C and only uses the pcap library. The tool is known to build under macOS Ventura, Ubuntu 22.04, and Rocky Linux 9.

To build the **dirconShark** tool all you need to do is clone the repo from GitHub and run 'make' at the top-level directory:

```bash
git clone https://github.com/elfrances/dirconShark.git
cd dirconShark
make
```
When building on Ubuntu you may need to install the 'libpcap-dev' package:

```bash
sudo apt-get install libpcap-dev
```

When building on Rocky Linux you may need to install the 'libpcap-dev' package:

```bash
sudo yum install libpcap-devel
```

## Usage

Running the tool with the option --help will show a "manual page" describing all the options:

```
SYNTAX:
    dirconShark [OPTIONS] <pcap-file>

    Dissect the Direct Connect (DIRCON) messages exchanged between a
    controller app (client) and a smart indoor trainer (server).

OPTIONS:
    --chr-uuid <uuid>
         Show only DIRCON messages that match the specified 16-bit UUID.
    --client-addr <addr>
        Specifies the IPv4 address of the client device: i.e. the controller
        app (FulGaz, Zwift, etc)
    --help
        Show this help and exit.
    --hex-dump
        Include a hex dump of the entire DIRCON message, in addition to the
        human-readable dissection.
    --msg-type <bitmask>
        Show only DIRCON messages that match the specified message types:
          0x02 - Discover Services
          0x04 - Discover Characteristics
          0x08 - Read Characteristic
          0x10 - Write Characteristic
          0x20 - Enable Characteristic Notifications
          0x40 - Unsolicited Characteristic Notification
    --server-addr <addr>
        Specifies the IPv4 address of the server device: i.e. the smart
        trainer (KICKR, etc)
    --src-dev {client | server}
        Process only DIRCON messages sent by the specified device.
    --tcp-port <num>
        Specifies the TCP port used by DIRCON. Default is 36866.
    --version
        Show version information and exit.

BUGS:
    Report bugs and enhancement requests to: marcelo_mourier@yahoo.com
```

Depending on how the packet capture was taken, the pcap file may include packets other than DIRCON messages, which the **dirconShark** tool will ignore.  This can cause gaps in the packet number sequence in the output of the tool.  

Notice also that a single TCP packet in the pcap may carry multiple DIRCON messages, or a fragment of a single message.  In the former case the tool will dissect each individual DIRCON message, all showing the same packet number and the same timestamp; and in the later case the tool will reassemble the fragmented message and will show it with the packet number and timestamp of the final packet.

## Examples

In the following examples the client was the FulGaz app (version 5.0.9) running on a Windows 11 PC with the IP address 192.168.0.247, and the server was a Wahoo KICKR V5 indoor trainer with the IP address 192.168.0.246.

### Example 1

In this example the pcap file includes all the initial DIRCON messages exchanged by FulGaz and the KICKR upon starting up the app and selecting the Direct Connect device from its GUI. 

Notice that packet #14 sent by the FulGaz client app carriers 3 individual DIRCON messages inside it:

```
./dirconShark --client-addr 192.168.0.247 --server-addr 192.168.0.246 pcaps/DIRCON-StartFulGazApp+SelectDirConInput.pcap | more

4 0.003509 6: client -> server
msgType: Discover Services (0x01)
seqNum: 1
dataLen: 0

6 0.007260 134: server -> client
msgType: Discover Services (0x01)
seqNum: 1
respCode: Success
dataLen: 128
svc: 0000180a-0000-1000-8000-00805f9b34fb (Device Information Service)
svc: a026ee01-0a7d-4ab3-97fa-f1500f9feb8b (Wahoo Fitness GEM Module Firmware Update Service)
svc: a026ee03-0a7d-4ab3-97fa-f1500f9feb8b (Wahoo Fitness EE03 Service)
svc: 00001818-0000-1000-8000-00805f9b34fb (Cycling Power Service)
svc: 00001826-0000-1000-8000-00805f9b34fb (Fitness Machine Service)
svc: 0000181c-0000-1000-8000-00805f9b34fb (User Data Service)
svc: a026ee0b-0a7d-4ab3-97fa-f1500f9feb8b (Wahoo Fitness Machine Service)
svc: a026ee06-0a7d-4ab3-97fa-f1500f9feb8b (Wahoo Fitness EE06 Service)

8 0.010564 22: client -> server
msgType: Discover Characteristics (0x02)
seqNum: 2
dataLen: 16
svc: 00001826-0000-1000-8000-00805f9b34fb (Fitness Machine Service)

10 0.014936 141: server -> client
msgType: Discover Characteristics (0x02)
seqNum: 2
respCode: Success
dataLen: 135
svc: 00001826-0000-1000-8000-00805f9b34fb (Fitness Machine Service)
chr: 00002acc-0000-1000-8000-00805f9b34fb (Fitness Machine Feature) [READ]
chr: 00002ad3-0000-1000-8000-00805f9b34fb (Training Status) [READ,NOTIFY]
chr: 00002ad9-0000-1000-8000-00805f9b34fb (Fitness Machine Control Point) [WRITE,NOTIFY]
chr: 00002ada-0000-1000-8000-00805f9b34fb (Fitness Machine Status) [NOTIFY]
chr: 00002ad2-0000-1000-8000-00805f9b34fb (Indoor Bike Data) [NOTIFY]
chr: 00002ad6-0000-1000-8000-00805f9b34fb (Supported Resistance Level Range) [READ]
chr: 00002ad8-0000-1000-8000-00805f9b34fb (Supported Power Range) [READ]

12 0.016355 23: client -> server
msgType: Write Characteristic (0x04)
seqNum: 3
dataLen: 17
chr: 00002ad9-0000-1000-8000-00805f9b34fb (Fitness Machine Control Point)
opCode: 0x00 (Request Control)

14 0.021162 23: client -> server
msgType: Write Characteristic (0x04)
seqNum: 4
dataLen: 17
chr: 00002ad9-0000-1000-8000-00805f9b34fb (Fitness Machine Control Point)
opCode: 0x07 (Start or Resume)

14 0.021162 25: client -> server
msgType: Write Characteristic (0x04)
seqNum: 5
dataLen: 19
chr: 00002ad9-0000-1000-8000-00805f9b34fb (Fitness Machine Control Point)
opCode: 0x04 (Set Target Resistance)
targetResistance: 0

14 0.021162 23: client -> server
msgType: Enable Characteristic Notifications (0x05)
seqNum: 6
dataLen: 17
chr: 00002ad2-0000-1000-8000-00805f9b34fb (Indoor Bike Data)
enable: 1

15 0.021961 22: server -> client
msgType: Write Characteristic (0x04)
seqNum: 3
respCode: Success
dataLen: 16
chr: 00002ad9-0000-1000-8000-00805f9b34fb (Fitness Machine Control Point)

18 0.032555 22: server -> client
msgType: Write Characteristic (0x04)
seqNum: 4
respCode: Success
dataLen: 16
chr: 00002ad9-0000-1000-8000-00805f9b34fb (Fitness Machine Control Point)

21 0.037341 22: server -> client
msgType: Enable Characteristic Notifications (0x05)
seqNum: 6
respCode: Success
dataLen: 16
chr: 00002ad2-0000-1000-8000-00805f9b34fb (Indoor Bike Data)

24 0.040240 22: server -> client
msgType: Write Characteristic (0x04)
seqNum: 5
respCode: Success
dataLen: 16
chr: 00002ad9-0000-1000-8000-00805f9b34fb (Fitness Machine Control Point)

27 0.204841 30: server -> client
msgType: Unsolicited Characteristic Notification (0x06)
seqNum: 0
dataLen: 24
chr: 00002ad2-0000-1000-8000-00805f9b34fb (Indoor Bike Data)
flags: 0x0044 [INSTANTANEOUS_SPEED,INSTANTANEOUS_CADENCE,INSTANTANEOUS_POWER]
instSpeed: 0.000 [kph]
instCadence: 0 [rpm]
instPower: 0 [W]
     .
     .
     .  
```

### Example 2

In this example we show only the periodic NOTIFY messages sent by the KICKR during an activity:

```
$ ./dirconShark --client-addr 192.168.0.247 --server-addr 192.168.0.246 --msg-type 0x40 pcaps/DIRCON-PedalingWithIncreasingCadence.pcap

2 0.000816 30: server -> client
msgType: Unsolicited Characteristic Notification (0x06)
seqNum: 147
dataLen: 24
chr: 00002ad2-0000-1000-8000-00805f9b34fb (Indoor Bike Data)
flags: 0x0044 [INSTANTANEOUS_SPEED,INSTANTANEOUS_CADENCE,INSTANTANEOUS_POWER]
instSpeed: 20.300 [kph]
instCadence: 62 [rpm]
instPower: 29 [W]

5 1.000645 30: server -> client
msgType: Unsolicited Characteristic Notification (0x06)
seqNum: 148
dataLen: 24
chr: 00002ad2-0000-1000-8000-00805f9b34fb (Indoor Bike Data)
flags: 0x0044 [INSTANTANEOUS_SPEED,INSTANTANEOUS_CADENCE,INSTANTANEOUS_POWER]
instSpeed: 21.310 [kph]
instCadence: 63 [rpm]
instPower: 54 [W]

8 2.000784 30: server -> client
msgType: Unsolicited Characteristic Notification (0x06)
seqNum: 149
dataLen: 24
chr: 00002ad2-0000-1000-8000-00805f9b34fb (Indoor Bike Data)
flags: 0x0044 [INSTANTANEOUS_SPEED,INSTANTANEOUS_CADENCE,INSTANTANEOUS_POWER]
instSpeed: 22.200 [kph]
instCadence: 65 [rpm]
instPower: 60 [W]

11 3.000810 30: server -> client
msgType: Unsolicited Characteristic Notification (0x06)
seqNum: 150
dataLen: 24
chr: 00002ad2-0000-1000-8000-00805f9b34fb (Indoor Bike Data)
flags: 0x0044 [INSTANTANEOUS_SPEED,INSTANTANEOUS_CADENCE,INSTANTANEOUS_POWER]
instSpeed: 23.200 [kph]
instCadence: 68 [rpm]
instPower: 65 [W]

14 4.000759 30: server -> client
msgType: Unsolicited Characteristic Notification (0x06)
seqNum: 151
dataLen: 24
chr: 00002ad2-0000-1000-8000-00805f9b34fb (Indoor Bike Data)
flags: 0x0044 [INSTANTANEOUS_SPEED,INSTANTANEOUS_CADENCE,INSTANTANEOUS_POWER]
instSpeed: 24.330 [kph]
instCadence: 71 [rpm]
instPower: 76 [W]
     .
     .
     .  
```

## References

Unofficial [DIRCON](https://github.com/elfrances/wahoo-fitness-tnp/) Specification 

Bluetooth [Cycling Power Service 1.1](https://www.bluetooth.com/specifications/specs/cycling-power-service-1-1/)

Bluetooth [Fitness Machine Service 1.0](https://www.bluetooth.com/specifications/specs/fitness-machine-service-1-0/)

Bluetooth [Assigned Numbers](https://www.bluetooth.com/specifications/specs/assigned-numbers/)

Bluetooth [GATT Specification Supplement 10](https://www.bluetooth.com/specifications/specs/gatt-specification-supplement/)



