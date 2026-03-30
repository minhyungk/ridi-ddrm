# Ri-di_ddrm

Command-line interface and GUI tool that extracts ebooks purchased from RIDIbooks. 
Currently supports epub, pdf, and zip(manga). 

> **Disclaimer**
> 
> All goods obtained through the use of this software must not be shared with, distributed to, or sold for any purpose to others, in any form, under any circumstances. Any consequences resulting from the violation of this provision are solely your responsibility, and the developers of this software bear no responsibility whatsoever. Use at your own risk. 

## Installation
0. Setup venv python path

1.  **Install dependencies:**
    ```bash
    pip install -r requirements.txt
    ```

## Usage

### 1. Prepare file to decode

1.  Run the Ridi app at least once, and open a book.
2.  Download the books from the purchases screen.

### Step 2: Decrypt Your Books

Use either CLI or GUI interface. 

#### Using the GUI

Run the GUI application:

```bash
python ridi_books_gui.py
```
Follow instructions on GUI. 

#### Using the CLI

```bash
python ridi_books.py --auto #automatically detects required fields
python ridi_books.p #CLI prompts you to fill in device_id and idx
```

## References
* https://github.com/hsj1/ridiculous
* https://github.com/Retro-Rex8/Ridi-DRM-Remover (GUI elements)