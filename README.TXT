Thank you for trying my program!

This project is based on https://www.aquinas.dev/projects/arpspoofC/ and must be run on a linux system.

Warning: Do not run this on any network, this attack will work on modern network infrastructure, a way to run this program via virtual machine is available on the aquinas website.

the arpspoof project requires five arguements in this order,

1.) Currect device network interface, obtained from ipconfig

2.) Current device MAC address

3.) The IP Address of the device you wish to pretend to be (this could be the router)

4.) The MAC address of the computer you are sending this ARP packet to

5.) the IP address you are sending the arp packet to

How this exploit works:

I build a raw socket that is able to send packets containing an ARP Header with its usual layout but the Sender hardware address and Sender protocol address (IP) do not match. The program puts the IP address of the device I wish to spoof along with my own hardware address. This causes the victim's computer to have a poisioned ARP cache and will send packets intended for the ip address speified by the third arguement instead go to the currect computer.

NOTE: Not all code has been written by me; however, anything to do with the exploit has all been written without external help
