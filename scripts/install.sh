#!/usr/bin/env bash

set -euo pipefail

APP=airaider
REPO="MaverickGH/ai-raider"
# Built locally: no image is published. The default of the program itself.
DEFAULT_IMAGE="ai-raider-sandbox:0.1.0"
SANDBOX_IMAGE="${AIRAIDER_IMAGE:-$DEFAULT_IMAGE}"

MUTED='\033[0;2m'
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

requested_version=${VERSION:-}
SKIP_DOWNLOAD=false

raw_os=$(uname -s)
os=$(echo "$raw_os" | tr '[:upper:]' '[:lower:]')
case "$raw_os" in
  Darwin*) os="macos" ;;
  Linux*) os="linux" ;;
  MINGW*|MSYS*|CYGWIN*) os="windows" ;;
esac

arch=$(uname -m)
if [[ "$arch" == "aarch64" ]]; then
  arch="arm64"
fi
if [[ "$arch" == "x86_64" ]]; then
  arch="x86_64"
fi

if [ "$os" = "macos" ] && [ "$arch" = "x86_64" ]; then
  # A shell under Rosetta on Apple Silicon also says x86_64. sysctl is in /usr/sbin, which
  # is not in every PATH; without it that machine would count as an Intel Mac.
  rosetta_flag=$(PATH="$PATH:/usr/sbin" sysctl -n sysctl.proc_translated 2>/dev/null || echo 0)
  if [ "$rosetta_flag" = "1" ]; then
    arch="arm64"
  else
    # Same text as INTEL_MAC_MESSAGE in airaider/interface/update_check.py.
    echo -e "${RED}There is no ready AiRaider package for Intel Macs any more.${NC}"
    echo "The cryptography library it needs has no safe ready-made package for them."
    echo "An install from source may work, but is not supported:"
    echo ""
    echo "  git clone https://github.com/$REPO && cd ai-raider && uv pip install -e ."
    echo ""
    exit 1
  fi
fi

combo="$os-$arch"
case "$combo" in
  linux-x86_64|linux-arm64|macos-arm64|windows-x86_64)
    ;;
  *)
    echo -e "${RED}Unsupported OS/Arch: $os/$arch${NC}"
    exit 1
    ;;
esac

archive_ext=".tar.gz"
if [ "$os" = "windows" ]; then
  archive_ext=".zip"
fi

target="$os-$arch"

if [ "$os" = "linux" ]; then
    if ! command -v tar >/dev/null 2>&1; then
         echo -e "${RED}Error: 'tar' is required but not installed.${NC}"
         exit 1
    fi
fi

if [ "$os" = "windows" ]; then
    if ! command -v unzip >/dev/null 2>&1; then
        echo -e "${RED}Error: 'unzip' is required but not installed.${NC}"
        exit 1
    fi
fi

INSTALL_DIR=$HOME/.airaider/bin

suggest_source_install() {
    echo -e "${MUTED}Install from source instead:${NC}"
    echo ""
    echo "  git clone https://github.com/$REPO && cd ai-raider && uv pip install -e ."
    echo ""
}

if [ -z "$requested_version" ]; then
    specific_version=$(curl --proto '=https' -s "https://api.github.com/repos/$REPO/releases/latest" | sed -n 's/.*"tag_name": *"v\([^"]*\)".*/\1/p' || true)
    if [[ -z "$specific_version" ]]; then
        echo -e "${RED}Failed to fetch version information${NC}"
        suggest_source_install
        exit 1
    fi
else
    specific_version=$requested_version
fi

filename="$APP-${specific_version}-${target}${archive_ext}"
release_api="https://api.github.com/repos/$REPO/releases/tags/v${specific_version}"
url="https://github.com/$REPO/releases/download/v${specific_version}/$filename"

print_message() {
    local level=$1
    local message=$2
    local color=""
    case $level in
        info) color="${NC}" ;;
        success) color="${GREEN}" ;;
        warning) color="${YELLOW}" ;;
        error) color="${RED}" ;;
    esac
    echo -e "${color}${message}${NC}"
}

check_existing_installation() {
    local found_paths=()
    while IFS= read -r -d '' path; do
        found_paths+=("$path")
    done < <(which -a airaider 2>/dev/null | tr '\n' '\0' || true)

    if [ ${#found_paths[@]} -gt 0 ]; then
        for path in "${found_paths[@]}"; do
            if [[ ! -e "$path" ]] || [[ "$path" == "$INSTALL_DIR/"* ]]; then
                continue
            fi

            if [[ -n "$path" ]]; then
                echo -e "${MUTED}Found existing airaider at: ${NC}$path"

                if [[ "$path" == *".local/bin"* ]]; then
                    echo -e "${MUTED}Removing old pipx installation...${NC}"
                    if command -v pipx >/dev/null 2>&1; then
                        pipx uninstall airaider-agent 2>/dev/null || true
                    fi
                    rm -f "$path" 2>/dev/null || true
                elif [[ -L "$path" || -f "$path" ]]; then
                    echo -e "${MUTED}Removing old installation...${NC}"
                    rm -f "$path" 2>/dev/null || true
                fi
            fi
        done
    fi
}

check_version() {
    if [[ -x "$INSTALL_DIR/ai-raider" ]]; then
        installed_version=$("$INSTALL_DIR/ai-raider" --version 2>/dev/null | awk '{print $2}' || echo "")
        if [[ "$installed_version" == "$specific_version" ]]; then
            print_message info "${GREEN}✓ AiRaider ${NC}$specific_version${GREEN} already installed${NC}"
            SKIP_DOWNLOAD=true
        elif [[ -n "$installed_version" ]]; then
            print_message info "${MUTED}Installed: ${NC}$installed_version ${MUTED}→ Upgrading to ${NC}$specific_version"
        fi
    fi
}

# "<name> <sha256 or ->" for every file of a release, from the answer of the GitHub API.
# Text inside the release notes cannot match: its quotes are escaped.
release_files() {
    tr ',{}' '\n\n\n' | sed -n \
        -e 's/^[[:space:]]*"name": *"\([^"]*\)".*/name \1/p' \
        -e 's/^[[:space:]]*"digest": *"sha256:\([0-9a-f]\{64\}\)".*/digest \1/p' \
        -e 's/^[[:space:]]*"browser_download_url":.*/end/p' |
        awk '$1 == "name" { name = substr($0, 6); digest = "-" }
             $1 == "digest" { digest = $2 }
             $1 == "end" && name != "" { print name " " digest; name = "" }'
}

file_sha256() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum < "$1" | cut -d ' ' -f 1
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 < "$1" | cut -d ' ' -f 1
    fi
}

# Sets expected_sha256 to the checksum GitHub publishes for the archive, or stops.
read_release_digest() {
    local answer files
    if ! answer=$(curl --proto '=https' -s -f --max-time 30 -L "$release_api"); then
        echo -e "${RED}Could not read release v$specific_version from GitHub${NC}, so its checksums are unknown."
        echo -e "${MUTED}The release may not exist, or GitHub limits requests from this address. Tried: ${NC}$release_api"
        suggest_source_install
        exit 1
    fi
    files=$(printf '%s\n' "$answer" | release_files)
    expected_sha256=$(printf '%s\n' "$files" | awk -v name="$filename" '$1 == name { found = $2 } END { print found }')
    if [ -z "$expected_sha256" ]; then
        echo -e "${RED}Release v$specific_version has no prebuilt binary for $target:${NC} $filename"
        if [ -n "$files" ]; then
            echo -e "${MUTED}Files of this release:${NC}"
            printf '%s\n' "$files" | sed 's/ [^ ]*$//; s/^/  /'
            echo -e "${MUTED}A file with another version in its name is not installed.${NC}"
        fi
        suggest_source_install
        exit 1
    fi
    if [ "$expected_sha256" = "-" ]; then
        echo -e "${RED}GitHub lists no sha256 checksum for $filename${NC}; not installed."
        suggest_source_install
        exit 1
    fi
}

download_and_install() {
    print_message info "\n${CYAN}🦉 Installing AiRaider${NC} ${MUTED}version: ${NC}$specific_version"
    print_message info "${MUTED}Platform: ${NC}$target\n"

    read_release_digest

    local tmp_dir=$(mktemp -d)
    cd "$tmp_dir"

    echo -e "${MUTED}Downloading...${NC}"
    if ! curl --proto '=https' -# -f -L -o "$filename" "$url" || [ ! -s "$filename" ]; then
        cd - > /dev/null
        rm -rf "$tmp_dir"
        echo -e "${RED}Download failed:${NC} $url"
        suggest_source_install
        exit 1
    fi

    local actual_sha256
    actual_sha256=$(file_sha256 "$filename")
    if [ "$actual_sha256" != "$expected_sha256" ]; then
        cd - > /dev/null
        rm -rf "$tmp_dir"
        if [ -z "$actual_sha256" ]; then
            echo -e "${RED}Neither sha256sum nor shasum is installed${NC}, so $filename cannot be checked; not installed."
        else
            echo -e "${RED}Checksum mismatch for $filename${NC}; not installed."
            echo -e "${MUTED}  published:  ${NC}$expected_sha256"
            echo -e "${MUTED}  downloaded: ${NC}$actual_sha256"
        fi
        exit 1
    fi

    # Nothing on this machine is touched before the archive is downloaded and checked.
    check_existing_installation
    mkdir -p "$INSTALL_DIR"

    echo -e "${MUTED}Extracting...${NC}"
    if [ "$os" = "windows" ]; then
        unzip -q "$filename"
        mv "airaider-${specific_version}-${target}.exe" "$INSTALL_DIR/ai-raider.exe"
    else
        tar -xzf "$filename"
        mv "airaider-${specific_version}-${target}" "$INSTALL_DIR/ai-raider"
        chmod 755 "$INSTALL_DIR/ai-raider"
    fi
    # Earlier versions of this script installed the binary under this name.
    rm -f "$INSTALL_DIR/airaider" "$INSTALL_DIR/airaider.exe"

    cd - > /dev/null
    rm -rf "$tmp_dir"

    echo -e "${GREEN}✓ AiRaider installed to $INSTALL_DIR${NC}"
}

# Hash of this release's build files, for the label that containers/build-sandbox.sh sets.
# A checkout compares it later. Prints nothing if it cannot be computed; the image then
# has no label and counts as old in a checkout.
sandbox_input_hash() {
    local tmp_dir file hash=""
    tmp_dir=$(mktemp -d)
    mkdir "$tmp_dir/containers"
    for file in input-hash.sh Dockerfile.airaider; do
        if ! curl --proto '=https' -s -f --max-time 30 -L -o "$tmp_dir/containers/$file" \
            "https://raw.githubusercontent.com/$REPO/v${specific_version}/containers/$file"; then
            rm -rf "$tmp_dir"
            return 0
        fi
    done
    hash=$(bash "$tmp_dir/containers/input-hash.sh" sandbox 2>/dev/null) || hash=""
    rm -rf "$tmp_dir"
    if [[ "$hash" =~ ^[0-9a-f]{64}$ ]]; then
        echo "$hash"
    fi
}

# Whether the project's build scripts produce this image name, whatever its tag and
# spelling. Nobody publishes it, so a pull would fetch what a stranger put on Docker Hub
# under that name. Same rules as is_built_locally in airaider/runtime/images.py.
is_built_locally() {
    local name host
    name=$(printf '%s' "${1%%@*}" | tr '[:upper:]' '[:lower:]')
    host="${name%%/*}"
    case "${host%:443}" in
        docker.io|index.docker.io|registry-1.docker.io|registry.hub.docker.com)
            name="${name#*/}" ;;
    esac
    name="${name#library/}"
    [ "${name%%:*}" = "${DEFAULT_IMAGE%%:*}" ]
}

check_docker() {
    # Docker reads the build files of this release straight from GitHub.
    local build=(docker build -f Dockerfile.airaider)
    if [ "$SANDBOX_IMAGE" = "$DEFAULT_IMAGE" ] && ! docker image inspect "$DEFAULT_IMAGE" >/dev/null 2>&1; then
        local input_hash
        input_hash=$(sandbox_input_hash)
        if [ -n "$input_hash" ]; then
            build+=(--label "ai-raider.build.sandbox=$input_hash")
        fi
    fi
    build+=(-t "$DEFAULT_IMAGE" "https://github.com/$REPO.git#v${specific_version}:containers")
    local get_image="${build[*]}"
    local own_build=false
    if [ "$SANDBOX_IMAGE" != "$DEFAULT_IMAGE" ]; then
        if is_built_locally "$SANDBOX_IMAGE"; then
            own_build=true
            get_image="git clone --branch v$specific_version https://github.com/$REPO"
            get_image+=" && TAG=$(printf '%q' "$SANDBOX_IMAGE") ./ai-raider/containers/build-sandbox.sh"
            case "$SANDBOX_IMAGE" in *-tools) get_image+=" --tools" ;; esac
        else
            get_image="docker pull $SANDBOX_IMAGE"
        fi
    fi

    echo ""
    if ! command -v docker >/dev/null 2>&1; then
        echo -e "${YELLOW}⚠ Docker not found${NC}"
        echo -e "${MUTED}AiRaider requires Docker to run the security sandbox.${NC}"
        echo -e "${MUTED}Please install Docker: ${NC}https://docs.docker.com/get-docker/"
        echo -e "${MUTED}Then get the sandbox image: ${NC}$get_image"
        echo ""
        return 0
    fi

    if ! docker info >/dev/null 2>&1; then
        echo -e "${YELLOW}⚠ Docker daemon not running${NC}"
        echo -e "${MUTED}Please start Docker and run: ${NC}$get_image"
        echo ""
        return 0
    fi

    echo -e "${MUTED}Checking for sandbox image...${NC}"
    if docker image inspect "$SANDBOX_IMAGE" >/dev/null 2>&1; then
        echo -e "${GREEN}✓ Sandbox image already available${NC}"
        return 0
    fi
    if [ "$own_build" = true ]; then
        # Which variant goes under a tag of their own is for the user to say.
        echo -e "${YELLOW}⚠ The sandbox image $SANDBOX_IMAGE is not on this machine${NC}"
        echo -e "${MUTED}It is not published in a registry. Build it with: ${NC}$get_image"
        return 0
    fi
    if [ "$SANDBOX_IMAGE" = "$DEFAULT_IMAGE" ]; then
        echo -e "${MUTED}Building sandbox image (this may take a few minutes)...${NC}"
        set -- "${build[@]}"
    else
        echo -e "${MUTED}Pulling sandbox image (this may take a few minutes)...${NC}"
        set -- docker pull "$SANDBOX_IMAGE"
    fi
    if "$@"; then
        echo -e "${GREEN}✓ Sandbox image is ready${NC}"
    else
        echo -e "${YELLOW}⚠ Failed to get the sandbox image${NC}"
        echo -e "${MUTED}Try again later: ${NC}$get_image"
    fi
    return 0
}

add_to_path() {
    local config_file=$1
    local command=$2

    if grep -Fxq "$command" "$config_file" 2>/dev/null; then
        print_message info "${MUTED}PATH already configured in ${NC}$config_file"
    elif [[ -w $config_file ]]; then
        echo -e "\n# airaider" >> "$config_file"
        echo "$command" >> "$config_file"
        print_message info "${MUTED}Successfully added ${NC}ai-raider ${MUTED}to \$PATH in ${NC}$config_file"
    else
        print_message warning "Manually add the directory to $config_file (or similar):"
        print_message info "  $command"
    fi
}

setup_path() {
    XDG_CONFIG_HOME=${XDG_CONFIG_HOME:-$HOME/.config}
    current_shell=$(basename "$SHELL")

    case $current_shell in
        fish)
            config_files="$HOME/.config/fish/config.fish"
            ;;
        zsh)
            config_files="${ZDOTDIR:-$HOME}/.zshrc ${ZDOTDIR:-$HOME}/.zshenv $XDG_CONFIG_HOME/zsh/.zshrc $XDG_CONFIG_HOME/zsh/.zshenv"
            ;;
        bash)
            config_files="$HOME/.bashrc $HOME/.bash_profile $HOME/.profile $XDG_CONFIG_HOME/bash/.bashrc $XDG_CONFIG_HOME/bash/.bash_profile"
            ;;
        ash)
            config_files="$HOME/.ashrc $HOME/.profile /etc/profile"
            ;;
        sh)
            config_files="$HOME/.ashrc $HOME/.profile /etc/profile"
            ;;
        *)
            config_files="$HOME/.bashrc $HOME/.bash_profile $XDG_CONFIG_HOME/bash/.bashrc $XDG_CONFIG_HOME/bash/.bash_profile"
            ;;
    esac

    config_file=""
    for file in $config_files; do
        if [[ -f $file ]]; then
            config_file=$file
            break
        fi
    done

    if [[ -z $config_file ]]; then
        print_message warning "No config file found for $current_shell. You may need to manually add to PATH:"
        print_message info "  export PATH=$INSTALL_DIR:\$PATH"
    elif [[ ":$PATH:" != *":$INSTALL_DIR:"* ]]; then
        case $current_shell in
            fish)
                add_to_path "$config_file" "fish_add_path $INSTALL_DIR"
                ;;
            zsh)
                add_to_path "$config_file" "export PATH=$INSTALL_DIR:\$PATH"
                ;;
            bash)
                add_to_path "$config_file" "export PATH=$INSTALL_DIR:\$PATH"
                ;;
            ash)
                add_to_path "$config_file" "export PATH=$INSTALL_DIR:\$PATH"
                ;;
            sh)
                add_to_path "$config_file" "export PATH=$INSTALL_DIR:\$PATH"
                ;;
            *)
                export PATH=$INSTALL_DIR:$PATH
                print_message warning "Manually add the directory to $config_file (or similar):"
                print_message info "  export PATH=$INSTALL_DIR:\$PATH"
                ;;
        esac
    fi

    if [ -n "${GITHUB_ACTIONS-}" ] && [ "${GITHUB_ACTIONS}" == "true" ]; then
        echo "$INSTALL_DIR" >> "$GITHUB_PATH"
        print_message info "Added $INSTALL_DIR to \$GITHUB_PATH"
    fi
}

verify_installation() {
    export PATH="$INSTALL_DIR:$PATH"

    local which_ai_raider=$(which ai-raider 2>/dev/null || echo "")

    if [[ "$which_ai_raider" != "$INSTALL_DIR/ai-raider" && "$which_ai_raider" != "$INSTALL_DIR/ai-raider.exe" ]]; then
        if [[ -n "$which_ai_raider" ]]; then
            echo -e "${YELLOW}⚠ Found conflicting ai-raider at: ${NC}$which_ai_raider"
            echo -e "${MUTED}Not removed: it may belong to pip, uv or pipx. Uninstall it there, or put $INSTALL_DIR first in PATH.${NC}"
        fi
    fi

    if [[ -x "$INSTALL_DIR/ai-raider" ]]; then
        local version=$("$INSTALL_DIR/ai-raider" --version 2>/dev/null | awk '{print $2}' || echo "unknown")
        echo -e "${GREEN}✓ AiRaider ${NC}$version${GREEN} ready${NC}"
    fi
}

check_version
if [ "$SKIP_DOWNLOAD" = false ]; then
    download_and_install
fi
setup_path
verify_installation
check_docker

echo ""
echo -e "${CYAN}  AI-Raider${NC} ${MUTED}— AI Penetration Testing Agent${NC}"
echo ""
echo -e "${MUTED}To get started:${NC}"
echo ""
echo -e "  ${CYAN}1.${NC} Set your environment:"
echo -e "     ${MUTED}export LLM_API_KEY='your-api-key'${NC}"
echo -e "     ${MUTED}export AIRAIDER_LLM='openai/gpt-5.4'${NC}"
echo ""
echo -e "  ${CYAN}2.${NC} Run a penetration test:"
echo -e "     ${MUTED}ai-raider --target https://example.com${NC}"
echo ""
echo -e "${MUTED}For more information visit ${NC}https://github.com/MaverickGH/ai-raider"
echo -e "${MUTED}Supported models ${NC}https://github.com/MaverickGH/ai-raider#readme"
echo -e "${MUTED}Questions and issues ${NC}https://github.com/MaverickGH/ai-raider/issues"
echo ""

echo -e "${YELLOW}→${NC} Run ${MUTED}source ~/.$(basename $SHELL)rc${NC} or open a new terminal"
echo ""
