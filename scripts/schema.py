"""Generate the embedded wire schema. Requires Python protobuf and the JS file
from npm pack protococktail@3.1058448691.0. Enums use their int32 wire type.
"""
import base64
import re
import sys
import zlib
from pathlib import Path
from google.protobuf.descriptor_pb2 import FileDescriptorSet, FieldDescriptorProto as F

source = Path(sys.argv[1]).read_text()
pool = FileDescriptorSet()
file = pool.file.add(name="wa.proto", package="proto", syntax="proto2")
stack = ["proto"]
messages = {}
for match in re.finditer(r"^( +)(\w+)\.(\w+) = \(function\(\) \{|^( +)(\w+)\.encode = function encode\(m, w, q\) \{(.*?)return w;", source, re.M | re.S):
    indent, parent, name, pad, encoder, body = match.groups()
    if name:
        level = len(indent) // 4
        stack[level:] = [name]
        continue
    assert stack[-1] == encoder, stack
    container = file.message_type if len(stack) == 2 else messages[".".join(stack[:-1])].nested_type
    msg = container.add(name=encoder)
    messages[".".join(stack)] = msg
    for block in re.split(r"\n +if \(m\.", body)[1:]:
        key = re.match(r"\w+", block)[0]
        tag = int(re.search(r"w.uint32\((\d+)\)", block)[1])
        field = msg.field.add(name=key, json_name=key, number=tag >> 3, label=F.LABEL_OPTIONAL)
        if "Object.keys" in block:
            entry = msg.nested_type.add(name=key[0].upper()+key[1:]+"Entry")
            entry.options.map_entry = True
            string_map = key == "musicUserIdMap"
            entry.field.add(name="key", number=1, type=F.TYPE_STRING if string_map else F.TYPE_UINT32)
            value = entry.field.add(name="value", number=2, type=F.TYPE_STRING if string_map else F.TYPE_MESSAGE)
            if not string_map:
                value.type_name = ".proto.Field"
            field.type = F.TYPE_MESSAGE
            field.type_name = "."+".".join(stack)+"."+entry.name
            field.label = F.LABEL_REPEATED
            continue
        if "[i]" in block:
            field.label = F.LABEL_REPEATED
        nested = re.search(r"\$root\.([\w.]+)\.encode\(m\.", block)
        if nested:
            field.type = F.TYPE_MESSAGE
            field.type_name = "."+nested[1]
        else:
            scalar = re.search(r"\.(\w+)\(m\.", block)[1]
            field.type = getattr(F, "TYPE_"+scalar.upper())
            if ".fork()" in block:
                field.options.packed = True
assert len(messages) == source.count(".encode = function encode(") == 642
data = zlib.compress(pool.SerializeToString(), 9)
Path("assets/schema.b64").write_bytes(base64.encodebytes(data))
print(len(messages), sum(len(m.field) for m in messages.values()))
