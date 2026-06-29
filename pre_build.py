"""
Pre-build script: generates all EMBED_FILES .S stubs and protobuf headers
that cmake normally generates during its build phase.
"""
import subprocess
import sys
import os

Import("env")

BUILD_DIR = env.subst("$BUILD_DIR")
PROJECT_DIR = env.subst("$PROJECT_DIR")
IDF_PATH = os.path.join(os.path.expanduser("~"), ".platformio/packages/framework-espidf@3.40405.230623")
CMAKE_BIN = os.path.join(os.path.expanduser("~"), ".platformio/packages/tool-cmake/bin/cmake")
EMBED_SCRIPT = os.path.join(IDF_PATH, "tools/cmake/scripts/data_file_embed_asm.cmake")

def generate_embed(src_path, output_name=None):
    """Generate .S assembly embed file for a binary resource."""
    if not output_name:
        output_name = os.path.basename(src_path)
    dst = os.path.join(BUILD_DIR, output_name + ".S")
    if not os.path.exists(dst):
        print(f"  Generating embed: {output_name}.S")
        subprocess.check_call([
            CMAKE_BIN,
            "-D", f"DATA_FILE={src_path}",
            "-D", f"SOURCE_FILE={dst}",
            "-D", "FILE_TYPE=BINARY",
            "-P", EMBED_SCRIPT
        ])
    return dst

def generate_protobuf():
    """Generate nanopb .pb.h/.pb.c files from .proto definitions."""
    proto_dir = os.path.join(PROJECT_DIR, "components/spotify/cspot/protobuf")
    out_dir = os.path.join(BUILD_DIR, "esp-idf/spotify/cspot/protobuf")
    os.makedirs(out_dir, exist_ok=True)

    protos = [f for f in os.listdir(proto_dir) if f.endswith(".proto")]
    missing = [f for f in protos if not os.path.exists(os.path.join(out_dir, f.replace(".proto", ".pb.h")))]

    if missing:
        for proto in missing:
            print(f"  Generating protobuf: {proto}")
            subprocess.check_call([
                sys.executable, "-m", "nanopb.generator.nanopb_generator",
                "-I", proto_dir,
                "-D", out_dir,
                os.path.join(proto_dir, proto)
            ])

def weaken_esp_app_desc():
    """Weaken esp_app_desc in libapp_update.a so app_squeezelite's definition wins."""
    import glob
    lib = os.path.join(BUILD_DIR, "esp-idf/app_update/libapp_update.a")
    if os.path.exists(lib):
        toolchain = os.path.join(os.path.expanduser("~"),
            ".platformio/packages/toolchain-xtensa-esp32s3/bin")
        objcopy = os.path.join(toolchain, "xtensa-esp32s3-elf-objcopy")
        subprocess.call([objcopy, "--weaken-symbol", "esp_app_desc", lib])

print("=== Pre-build: generating embedded files ===")

# display component: note.jpg
generate_embed(os.path.join(PROJECT_DIR, "components/display/note.jpg"))

# squeezelite component: vu_s.data, arrow.data
generate_embed(os.path.join(PROJECT_DIR, "components/squeezelite/vu_s.data"))
generate_embed(os.path.join(PROJECT_DIR, "components/squeezelite/arrow.data"))

# wifi-manager webapp files
webapp_dir = os.path.join(PROJECT_DIR, "components/wifi-manager/webapp/dist")
webapp_files = [
    "css/index.3b0bbfde52d921a84f9b.css.gz",
    "favicon-32x32.png",
    "index.html.gz",
    "js/index.d35fda.bundle.js.gz",
    "js/node_vendors.d35fda.bundle.js.gz",
]
for wf in webapp_files:
    src = os.path.join(webapp_dir, wf)
    if os.path.exists(src):
        generate_embed(src, os.path.basename(wf))

# spotify/cspot: protobuf .pb.h files
generate_protobuf()

print("=== Pre-build complete ===")
