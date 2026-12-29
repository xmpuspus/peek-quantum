# How to repeat the pip check

The [recording](hero.tape) uses two official Python images. Both runs used Linux on arm64/v8. We ran `pip --version` in each image with networking off. Both printed the same line.

```text
pip 25.0.1 from /usr/local/lib/python3.12/site-packages/pip (python 3.12)
```

| Docker tag | Local image ID from Docker | Client offer |
|---|---|---|
| `python:3.12-slim-bookworm` | `sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2` | BAD |
| `python:3.12-slim-trixie` | `sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76` | GOOD |

From the project folder, check the image ID and pip version before you compare the answers. Docker downloads any image you do not have. Tags can change.

```sh
(
  set -e
  for tag in bookworm trixie
  do
    image=python:3.12-slim-$tag
    docker run --rm --network none "$image" pip --version
    docker image inspect --format '{{.Id}} {{.Os}}/{{.Architecture}}{{with .Variant}}/{{.}}{{end}}' "$image"
    code=0
    sh peek.sh image "$image" pip index versions requests -i https://PEEK/simple || code=$?
    case $tag:$code in
      bookworm:1|trixie:0) ;;
      *) echo "The result for $tag differs from the recording." >&2; exit 1;;
    esac
  done
)
```

The local listener sees the start of the connection. This check does not send a request to PyPI or install Requests.
