import json
import sys
import re
import os
import logging
from datetime import datetime

logging.basicConfig(
    filename="callflow.log",       # 输出文件名
    filemode="w",                # "w" 覆盖，"a" 追加
    format="%(asctime)s - %(levelname)s - %(message)s",
    level=logging.INFO           # 日志级别
)

def split_json_blocks(text):
    discard_incident = 'messages": ['
    idx = text.find(discard_incident)
    # 定位到该行换行结束位置
    end_of_line = text.find('\n', idx)
    text = text[end_of_line + 1:]  # 剪掉头部
    # 去掉最后一个 `]`及后面内容
    last_bracket = text.rfind(']')
    if last_bracket != -1:
        text = text[:last_bracket]

    blocks = []
    brace_count = 0
    current = ""
    for ch in text:
        if ch == '{':
            brace_count += 1
        if brace_count > 0:
            current += ch
        if ch == '}':
            brace_count -= 1
            if brace_count == 0:
                blocks.append(current.strip())
                current = ""
    logging.info(f"[DEBUG] Detected {len(blocks)} JSON blocks in file.")
    return blocks

def handle_ir_skey_msg(data):
    info = {}
    tlv = data.get("IM_msg_tlv_info", {})
    parsed_value = tlv.get("parsed_value", {})
    tag_name = tlv.get("tag_name", "")

    im_type_name = (
            data.get("immsg_header_part", {})
            .get("fix_header_part", {})
            .get("im_type_name", "")
        )
    if im_type_name:
        info["tag_name"] = f"{tag_name} ({im_type_name})"
    else:
        info["tag_name"] = tag_name

    skey_values = []

    # 多 SKEY
    if tag_name in ("IR_SKEY_TAKEOVR", "IR_SKEY_BULK_DELETE"):
        for item in parsed_value.get("skeyList", []):
            skey = item.get("skey")
            skey_grp = item.get("skeyGroupId")
            if skey:
                if skey_grp:
                    skey_values.append(f"skey: {skey} (group: {skey_grp})")
                else:
                    skey_values.append(f"skey: {skey}")

    # 单 SKEY
    else:
        skey_data = parsed_value.get("skeydata", {})
        skey = skey_data.get("skey")
        skey_grp = skey_data.get("skeyGroupId")
        if skey:
            if skey_grp:
                skey_values.append(f"skey: {skey} (group: {skey_grp})")
            else:
                skey_values.append(f"skey: {skey}")

    if skey_values:
        info["skey_list"] = skey_values

    # join all the info into a single label
    info_parts = [info["tag_name"]]
    if "skey_list" in info:
        for skey_entry in info["skey_list"]:
            info_parts.append(f"{skey_entry}")
    info_ir_skey_msg = "<br/>".join(info_parts)

    logging.info(f"add event {info_ir_skey_msg}")
    return info_ir_skey_msg

def handle_fpctrlmsg_msg(data):
    info_content = []
    ctrl_msg_type_name = (
        data.get("parsed_protobuf", {})
        .get("message_data", {})
        .get("hdr", {})
        .get("msgTypeName", "")
    )
    info_content.append(f"{ctrl_msg_type_name}")
    flows = data.get("parsed_protobuf", {}).get("message_data", {}).get("flows", [])
    for item in flows:
        info_content.append(f"Flow: {item.get('remoteIp', '')}({item.get('remotePort', '')})")
        info_content.append(f"bephInstId:{item.get('bephInstId', '')}")
        ngssContext = item.get("ngssContext", "")
        if ngssContext:
            info_content.append(f"ngssContext: {ngssContext}")
        flowIsAnchoredOnISBeph = item.get("flowIsAnchoredOnISBeph", "")
        if flowIsAnchoredOnISBeph:
            info_content.append(f"flowIsAnchoredOnISBeph: {flowIsAnchoredOnISBeph}")

    acks = data.get("parsed_protobuf", {}).get("message_data", {}).get("ack", [])
    for item in acks:
        info_content.append(f"ACK")
        info_content.append(f"ngssContext: {item.get('ngssContext', '')}")
        info_content.append(f"curBephGroupId: {item.get('curBephGroupId', '')}")
        info_content.append(f"ackResult: {item.get('ackResult', '')}")

    # join all the info into a single label
    info_ctrl_msg = "<br/>".join(info_content)
    logging.info(f"add event {info_ctrl_msg}")
    return info_ctrl_msg


def extract_info_from_one_block(block, idx=None):
    """从一个 JSON 块提取 mermaid 所需字段"""
    try:

        data = json.loads(block)
        tag_name = data.get("IM_msg_tlv_info", {}).get("tag_name", "")
        ctrl_msg_type_name = (
            data.get("parsed_protobuf", {})
            .get("message_data", {})
            .get("hdr", {})
            .get("msgTypeName", "")
        )
        if not (tag_name.startswith("IR_SKEY") or ctrl_msg_type_name.startswith("FPCTRLMSG")):
        #     logging.info(f"[SKIP-{idx}] Non IR_SKEY tag: {tag_name}")
            return None  # 跳过不符合条件的块

        timestamp = data.get("timestamp", "unknown time")
        src_ip = data.get("src_ip", "unknown_src")
        dst_ip = data.get("dst_ip", "unknown_dst")

        info = {
        "timestamp": timestamp,
        "src_ip": src_ip,
        "dst_ip": dst_ip
        }

        if tag_name.startswith("IR_SKEY"):
            detail = handle_ir_skey_msg(data)
        elif ctrl_msg_type_name.startswith("FPCTRLMSG"):
            detail = handle_fpctrlmsg_msg(data)
        #     print(f"{detail}")
        else:
            logging.info(f"[SKIP-{idx}] Non IR_SKEY or FPCTRLMSG tag: {tag_name}{ctrl_msg_type_name}")
            return None  # 跳过不符合条件的块

        info["msg_info"] = detail

        logging.info(f"[OK-{idx}] Parsed {tag_name}{ctrl_msg_type_name} from {src_ip} -> {dst_ip} at {timestamp}")
        return info

    except Exception as e:
        print(f"[WARN-{idx}] Failed to parse block: {e}")
        return None



def build_vm_ip_mapping(log_dir):
    """扫描日志目录，返回 vm_ip -> prefix(aaa) 的映射字典"""
    LOG_DIR = "./"

    RE_FILENAME = re.compile(r"(.+?)_.+?_logs\.txt$")  # 提取文件名前半段
    RE_VM_IP = re.compile(r'"vm_ip"\s*:\s*"([^"]+)"')  # 提取 vm_ip

    vm_ip_mapping = {}
    for root, _, files in os.walk(log_dir):
        for file in files:
            match_filename = RE_FILENAME.match(file)
            if not match_filename:
                continue

            prefix = match_filename.group(1)
            file_path = os.path.join(root, file)

            try:
                with open(file_path, "r", encoding="utf-8") as f:
                    content = f.read()
            except:
                with open(file_path, "r", encoding="latin-1") as f:
                    content = f.read()

            match_ip = RE_VM_IP.search(content)
            if match_ip:
                vm_ip = match_ip.group(1)
                vm_ip_mapping[vm_ip] = prefix

    return vm_ip_mapping

def generate_mermaid(events):
    """生成 Mermaid sequenceDiagram 脚本"""
    participants = set()
    for ev in events:
        participants.add(ev["src_ip"])
        participants.add(ev["dst_ip"])

    mermaid = [
        '%%{init: {"themeCSS": ".messageText {text-align: left;}"} }%%',
        "sequenceDiagram"
    ]

    vm_ip_mapping = build_vm_ip_mapping("./")
    for ip, prefix in vm_ip_mapping.items():
        logging.info(f"{ip} -> {prefix}")

    for p in sorted(participants):
        mermaid.append(f"    participant {p} as {vm_ip_mapping.get(p, p)}<br/>({p})")

    for i, ev in enumerate(sorted(events, key=lambda x: x["timestamp"]), start=1):
        mermaid.append(f"    {ev['src_ip']}->>{ev['dst_ip']}: {ev['msg_info']}<br/>{ev['timestamp']}")

        logging.info(f"[TRACE] Added event {i}: {ev['src_ip']} -> {ev['dst_ip']} : {ev['msg_info']}")

    return "\n".join(mermaid)


def main():
    if len(sys.argv) < 2:
        print("用法: python3 generate_mermaid.py <file1> [file2 ...]")
        sys.exit(1)

    all_events = []
    
    for filename in sys.argv[1:]:
        logging.info(f"\n[INFO] Reading {filename} ...")
        with open(filename, "r", encoding="utf-8") as f:
            text = f.read()

        blocks = split_json_blocks(text)
        for idx, block in enumerate(blocks, start=1):
            info = extract_info_from_one_block(block, idx)
            if info:
                all_events.append(info)

    logging.info(f"\n[INFO] Total valid events: {len(all_events)}")

    if not all_events:
        print("[WARN] No valid events found, nothing to generate.")
        return

    all_events.sort(key=lambda x: x["timestamp"])
    mermaid_script = generate_mermaid(all_events)

    output_file = "callflow.mmd"
    with open(output_file, "w", encoding="utf-8") as out:
        out.write(mermaid_script)

    print(f"\n[OK] Mermaid diagram written to {output_file}")
    print(f"\n[OK] log written to callflow.log")


if __name__ == "__main__":
    main()
