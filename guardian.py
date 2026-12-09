
import csv

import os

import re

import time

from datetime import datetime

from concurrent.futures import ThreadPoolExecutor

import yaml

from netmiko import ConnectHandler



BASE_DIR = os.path.dirname(os.path.abspath(__file__))

INVENTORY_FILE = os.path.join(BASE_DIR, "inventory.yaml")

POLICY_FILE = os.path.join(BASE_DIR, "desired_state.yaml")

CSV_FILE = os.path.join(BASE_DIR, "monitoring_log_106.csv")



CSV_FIELDS = [

    "timestamp",

    "cycle",

    "device",

    "code",

    "item",

    "expected",

    "actual",

    "status",

    "action"

]





def load_yaml(path):

    with open(path, "r", encoding="utf-8") as file:

        data = yaml.safe_load(file)



    if not isinstance(data, dict):

        raise ValueError(f"File {os.path.basename(path)} tidak berisi YAML yang valid.")



    return data





def get_devices(inventory):

    all_data = inventory.get("all", {})

    all_vars = all_data.get("vars", {})

    children = all_data.get("children", {})

    devices = []



    for group_name in ("routers", "switches"):

        group_data = children.get(group_name, {})

        group_vars = group_data.get("vars", {})

        hosts = group_data.get("hosts", {})



        for device_name, host_vars in hosts.items():

            settings = {}

            settings.update(all_vars)

            settings.update(group_vars)

            settings.update(host_vars or {})



            devices.append({

                "name": device_name,

                "role": group_name,

                "host": settings.get("ansible_host"),

                "username": settings.get("ansible_user"),

                "password": settings.get("ansible_password"),

                "secret": settings.get("ansible_become_password", "")

            })



    return devices





def check_hostname(conn, device, policy):

    prompt = conn.find_prompt().strip()

    actual = re.sub(r"\([^)]*\)", "", prompt).rstrip("#>").strip()

    expected = f"{device['name']}-{policy['npm_xyz']}"



    if actual.lower() == expected.lower():

        return ["GS-01", "hostname", expected, actual, "COMPLIANT"]



    return [

        "GS-01",

        "hostname",

        expected,

        f"renamed to {actual}",

        "DRIFT"

    ]





def check_syslog(conn, policy):

    expected_ip = policy["syslog_server"]

    expected = f"logging host {expected_ip}"



    output = conn.send_command("show running-config | include logging")



    logging_hosts = re.findall(

        r"^\s*logging\s+host\s+(\S+)",

        output,

        flags=re.IGNORECASE | re.MULTILINE

    )



    if logging_hosts == [expected_ip]:

        return ["GS-02", "syslog", expected, expected, "COMPLIANT"]



    if logging_hosts:

        actual = "wrong syslog host: " + ", ".join(logging_hosts)

    else:

        actual = "missing"



    return ["GS-02", "syslog", expected, actual, "DRIFT"]





def check_loopback(conn, policy):

    loopback = policy["router_policy"]["loopback"]

    interface = loopback["name"]

    expected_ip = loopback["ip"]

    expected_description = loopback["description"]



    expected = (

        f"{interface} {expected_ip}/32; "

        f"description {expected_description}"

    )



    output = conn.send_command("show ip interface brief")

    interface_line = None



    for line in output.splitlines():

        match = re.match(

            r"^\s*(\S+)\s+(\S+)\s+\S+\s+\S+\s+"

            r"((?:administratively\s+)?(?:up|down))\s+(up|down)\s*$",

            line,

            flags=re.IGNORECASE

        )



        if match and match.group(1).lower() == interface.lower():

            interface_line = match

            break



    if interface_line is None:

        return ["GS-03", "loopback", expected, "missing", "DRIFT"]



    actual_ip = interface_line.group(2)

    interface_status = interface_line.group(3).strip().lower()

    protocol_status = interface_line.group(4).strip().lower()



    if interface_status == "administratively down":

        return ["GS-03", "loopback", expected, "shutdown", "DRIFT"]



    if actual_ip != expected_ip:

        return [

            "GS-03",

            "loopback",

            expected,

            f"wrong IP: {actual_ip}",

            "DRIFT"

        ]



    if interface_status != "up" or protocol_status != "up":

        return [

            "GS-03",

            "loopback",

            expected,

            "interface down",

            "DRIFT"

        ]



    config = conn.send_command(

        f"show running-config interface {interface}"

    )



    description_match = re.search(

        r"^\s*description\s+(.+?)\s*$",

        config,

        flags=re.IGNORECASE | re.MULTILINE

    )



    if description_match is None:

        return [

            "GS-03",

            "loopback",

            expected,

            "description missing",

            "DRIFT"

        ]



    actual_description = description_match.group(1).strip()



    if actual_description != expected_description:

        return [

            "GS-03",

            "loopback",

            expected,

            f"wrong description: {actual_description}",

            "DRIFT"

        ]



    return [

        "GS-03",

        "loopback",

        expected,

        f"{actual_ip} up; description OK",

        "COMPLIANT"

    ]





def check_vlan(conn, policy):

    vlan = policy["switch_policy"]["critical_vlan"]

    vlan_id = str(vlan["id"])

    expected_name = vlan["name"]

    expected = f"VLAN {vlan_id} name {expected_name}"



    output = conn.send_command("show vlan brief")

    vlan_name = None



    for line in output.splitlines():

        match = re.match(r"^\s*(\d+)\s+(\S+)", line)



        if match and match.group(1) == vlan_id:

            vlan_name = match.group(2)

            break



    if vlan_name is None:

        return ["GS-04", "vlan", expected, "missing", "DRIFT"]



    if vlan_name.lower() != expected_name.lower():

        return [

            "GS-04",

            "vlan",

            expected,

            f"wrong name: {vlan_name}",

            "DRIFT"

        ]



    return [

        "GS-04",

        "vlan",

        expected,

        f"VLAN {vlan_id} name {vlan_name}",

        "COMPLIANT"

    ]





def make_result(device, cycle, check):

    code, item, expected, actual, status = check



    return {

        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),

        "cycle": cycle,

        "device": device["name"],

        "code": code,

        "item": item,

        "expected": expected,

        "actual": actual,

        "status": status,

        "action": "NONE"

    }





def poll_device(device, policy, cycle):

    checks = []

    connection = None



    try:

        if (

            not device["host"]

            or not device["username"]

            or device["password"] is None

        ):

            raise ValueError("data koneksi perangkat tidak lengkap")



        connection = ConnectHandler(

            device_type="cisco_ios",

            host=device["host"],

            username=device["username"],

            password=device["password"],

            secret=device["secret"],

            timeout=10,

            auth_timeout=10,

            banner_timeout=10,

            fast_cli=False

        )



        if device["secret"] and not connection.check_enable_mode():

            connection.enable()



        checks.append(check_hostname(connection, device, policy))

        checks.append(check_syslog(connection, policy))



        if device["role"] == "routers":

            checks.append(check_loopback(connection, policy))

        else:

            checks.append(check_vlan(connection, policy))



    except Exception as error:

        message = f"cannot connect: {type(error).__name__}: {error}"



        expected_checks = [

            (

                "GS-01",

                "hostname",

                f"{device['name']}-{policy['npm_xyz']}"

            ),

            (

                "GS-02",

                "syslog",

                f"logging host {policy['syslog_server']}"

            )

        ]



        if device["role"] == "routers":

            loopback = policy["router_policy"]["loopback"]



            expected_checks.append((

                "GS-03",

                "loopback",

                f"{loopback['name']} {loopback['ip']}/32; "

                f"description {loopback['description']}"

            ))

        else:

            vlan = policy["switch_policy"]["critical_vlan"]



            expected_checks.append((

                "GS-04",

                "vlan",

                f"VLAN {vlan['id']} name {vlan['name']}"

            ))



        checks = [

            [code, item, expected, message, "UNREACHABLE"]

            for code, item, expected in expected_checks

        ]



    finally:

        if connection is not None:

            connection.disconnect()



    return [

        make_result(device, cycle, check)

        for check in checks

    ]





def poll_all(devices, policy, cycle):

    with ThreadPoolExecutor(max_workers=len(devices)) as executor:

        results = executor.map(

            lambda device: poll_device(device, policy, cycle),

            devices

        )



        return [

            row

            for device_results in results

            for row in device_results

        ]





def write_csv(rows):

    file_exists = os.path.exists(CSV_FILE)

    write_header = (

        not file_exists

        or os.path.getsize(CSV_FILE) == 0

    )



    with open(

        CSV_FILE,

        "a",

        newline="",

        encoding="utf-8"

    ) as file:

        writer = csv.DictWriter(

            file,

            fieldnames=CSV_FIELDS

        )



        if write_header:

            writer.writeheader()



        writer.writerows(rows)





def main():

    inventory = load_yaml(INVENTORY_FILE)

    policy = load_yaml(POLICY_FILE)

    devices = get_devices(inventory)



    if len(devices) != 7:

        raise ValueError(

            f"Jumlah perangkat harus 7, "

            f"tetapi ditemukan {len(devices)}."

        )



    if not policy.get("npm_xyz") or not policy.get("syslog_server"):

        raise ValueError(

            "npm_xyz atau syslog_server belum diatur "

            "di desired_state.yaml."

        )



    poll_interval = int(

        policy.get("guardian", {}).get("poll_interval", 15)

    )



    if poll_interval <= 0:

        raise ValueError("poll_interval harus lebih dari 0.")



    device_names = ", ".join(

        device["name"] for device in devices

    )



    print(

        f"[GUARDIAN-106] monitoring {device_names} "

        f"every {poll_interval}s"

    )

    print("Mode: WATCH ONLY | CSV action: NONE")



    cycle = 0



    try:

        while True:

            cycle += 1

            cycle_start = time.time()



            timestamp = datetime.now().strftime(

                "%Y-%m-%d %H:%M:%S"

            )



            print(f"\n[{timestamp}] === cycle {cycle} ===")



            rows = poll_all(devices, policy, cycle)

            write_csv(rows)



            for row in rows:

                if row["status"] == "COMPLIANT":

                    label = "OK"

                elif row["status"] == "DRIFT":

                    label = "DRIFT"

                else:

                    label = "UNREACHABLE"



                print(

                    f"[{label}] {row['device']} "

                    f"{row['code']} {row['item']}: "

                    f"{row['actual']}"

                )



            elapsed = time.time() - cycle_start



            print(

                f"polled {len(devices)} devices "

                f"in {elapsed:.1f}s"

            )

            print(f"CSV rows written: {len(rows)}")



            time.sleep(max(0, poll_interval - elapsed))



    except KeyboardInterrupt:

        print(

            "\n[GUARDIAN-106] monitoring stopped "

            "by user (Ctrl+C)."

        )





if __name__ == "__main__":

    main()

