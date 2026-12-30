#!/usr/bin/env python3
"""
Author: randomstr1ng
Description:
Helper script to convert nmap scan xml results to a list of ip:port pairs, which can be used as a target list for nuclei scanner.
If a hostname was provided as a input of nmap instead of an ip address, the hostname will be used within the target list. 
"""

import xmltodict, json, os, sys
from argparse import ArgumentParser

banner = """
   _____      ___   ___ ___    ___ ___   _   ___ 
  / _ \ \    / /_\ / __| _ \  / __| _ ) /_\ / __|
 | (_) \ \/\/ / _ \\\\__ \  _/ | (__| _ \/ _ \\\\__ \ 
  \___/ \_/\_/_/ \_\___/_|    \___|___/_/ \_\___/ 
  SAP Attack Surface Discovery Project                                                 
"""


def arguments():
    description = "Script to convert nmap scan xml results to a list of ip:port pairs, which can be used as a target list for nuclei scanner."
    usage = "%(prog)s [options]"
    parser = ArgumentParser(usage=usage, description=description)
    target = parser.add_argument_group("Target")
    target.add_argument("-i", "--input-file", dest="IN_FILE", help="Input file / filename", required=True)
    target.add_argument("-o", "--output-file", dest="OUT_FILE", help="Input file / filename", required=True)
    target.add_argument("-v", "--verbose", dest="VERBOSE", help="enable verbose output", action="store_true")
    options = parser.parse_args()
    return options


def read_nmap_result(IN_FILE):
    with open(IN_FILE, "r") as file:
        return json.dumps(xmltodict.parse(file.read()))


def eval_entry(item):
    if item.get("hostnames") == None:
        return item["address"].get("@addr")
    elif isinstance(item.get("hostnames")["hostname"], list):
        if item.get("hostnames") == None or item.get("hostnames")["hostname"][0]["@type"] == "PTR":
            return item["address"].get("@addr")
        else:
            if item["hostnames"]["hostname"][0]["@type"] == "user":
                return item["hostnames"]["hostname"][0]["@name"]
    elif isinstance(item.get("hostnames")["hostname"], dict):
        if item.get("hostnames")["hostname"]["@type"] == "PTR":
            return item["address"].get("@addr")
        else:
            if item["hostnames"]["hostname"]["@type"] == "user":
                return item["hostnames"]["hostname"]["@name"]


def main():
    print(banner)
    options = arguments()
    print("[*] Generating Target list...")
    if options.VERBOSE:
        print("[*] Targets:")
    data = json.loads(read_nmap_result(options.IN_FILE))
    # xmltodict returns a dict for a single <host> element and a list for several,
    # independent of the @total counter (which also counts hosts that were down).
    # A scan where no host was up has no "host" key at all.
    hosts = data["nmaprun"].get("host", [])
    if type(hosts) == dict:
        hosts = [hosts]
    with open(options.OUT_FILE, "w") as file:
        for item in hosts:
            target = eval_entry(item)
            ports = item.get("ports")
            port_entry = ports.get("port") if type(ports) == dict else None
            if port_entry == None:
                # host was up but none of the scanned ports were open,
                # so <ports> only holds an <extraports> summary
                if options.VERBOSE:
                    print(f'{target}: no open ports, skipped')
                continue
            if type(port_entry) == list:
                for port in port_entry:
                    if options.VERBOSE:
                        print(f'{target}:{port.get("@portid")}')
                    file.writelines(f'{target}:{port.get("@portid")}\n')
            elif type(port_entry) == dict:
                if options.VERBOSE:
                    print(f'{target}:{port_entry["@portid"]}')
                file.writelines(f'{target}:{port_entry["@portid"]}\n')
            else:
                print(target, ": Port object type exception: list or dict expected. Recieved:",
                      type(port_entry))
                print(ports)
                sys.exit()

    print(f"[*] Targets written to {os.path.abspath(options.OUT_FILE)}")
    print("[*] Done")


main()
