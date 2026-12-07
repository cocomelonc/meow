// Add a native listing to a raw WAMR AOT import. The input bytes stay intact.
//@category WASM.AOT

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.program.model.symbol.SourceType;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.HexFormat;
import java.util.List;

public class AotListing extends GhidraScript {
  private String name(String hex) {
    return new String(HexFormat.of().parseHex(hex), StandardCharsets.UTF_8);
  }

  private int callSite(byte[] code, int off, int machine, int type) {
    // x86 E8 rel32: the relocation names the operand, not the opcode.
    if (machine == 62 && (type == 2 || type == 4) &&
        off > 0 && off <= code.length - 4 && (code[off - 1] & 0xff) == 0xe8) {
      return off - 1;
    }
    // AArch64 CALL26: imm26 is inside the BL instruction word.
    if (machine == 183 && type == 283 && off % 4 == 0 &&
        off <= code.length - 4 && (code[off + 3] & 0xfc) == 0x94) {
      return off;
    }
    return -1;
  }

  @Override
  public void run() throws Exception {
    String[] args = getScriptArgs();
    File file = args.length == 1 ? new File(args[0]) : askFile("Select the AOT sidecar", "Open");
    List<String> lines = Files.readAllLines(file.toPath());
    if (lines.size() < 3 || !lines.getLast().equals("END") ||
        !lines.getFirst().matches("[a-f0-9]{64}") ||
        !lines.getFirst().equalsIgnoreCase(currentProgram.getExecutableSHA256())) {
      throw new IllegalArgumentException("Incomplete sidecar or SHA-256 mismatch");
    }

    String[] map = lines.get(1).split("\t", -1);
    if (map.length != 4 || !map[0].equals("M")) {
      throw new IllegalArgumentException("Missing code range");
    }
    int machine = Integer.parseInt(map[1]);
    String language = switch (machine) {
      case 62 -> "x86:LE:64:default";
      case 183 -> "AARCH64:LE:64:v8A";
      default -> throw new IllegalArgumentException("Unsupported machine " + machine);
    };
    if (!currentProgram.getLanguageID().getIdAsString().equals(language)) {
      throw new IllegalArgumentException("Import with processor " + language);
    }

    Memory memory = currentProgram.getMemory();
    int fileOff = Integer.parseInt(map[2]);
    int size = Integer.parseInt(map[3]);
    Address image = currentProgram.getImageBase();
    MemoryBlock raw = memory.getBlock(image);
    if (image.getOffset() != 0 || raw == null || !raw.getStart().equals(image) ||
        fileOff < 0 || size <= 0 || (long)fileOff + size > raw.getSize()) {
      throw new IllegalArgumentException("Import the full AOT as Raw Binary at address zero");
    }
    if (memory.getBlock("aot_code") != null) {
      throw new IllegalArgumentException("aot_code already exists in this program");
    }
    byte[] code = new byte[size];
    if (memory.getBytes(image.add(fileOff), code) != size) {
      throw new IllegalArgumentException("Incomplete raw code bytes");
    }

    Address base = image.add(0x10000000);
    MemoryBlock block = memory.createInitializedBlock("aot_code", base, size, (byte)0, monitor, false);
    memory.setBytes(base, code);
    block.setWrite(false);
    block.setExecute(true);
    raw.setExecute(false);

    int functions = 0, calls = 0, unresolved = 0;
    ReferenceManager refs = currentProgram.getReferenceManager();
    for (String line : lines.subList(2, lines.size() - 1)) {
      monitor.checkCancelled();
      String[] fields = line.split("\t", -1);
      if (fields[0].equals("F") && fields.length == 4) {
        int start = Integer.parseInt(fields[1]);
        int end = Integer.parseInt(fields[2]);
        if (start < 0 || start >= size || end < start || end > size) {
          throw new IllegalArgumentException("Function outside native code");
        }
        if (start == end) continue;
        String functionName = name(fields[3]).replace('#', '_');
        Address at = base.add(start);
        new DisassembleCommand(at, new AddressSet(at, base.add(end - 1)), true)
          .applyTo(currentProgram, monitor);
        Function function = getFunctionAt(at);
        if (function == null) function = createFunction(at, functionName);
        if (function != null) {
          function.setName(functionName, SourceType.USER_DEFINED);
          functions++;
        }
      } else if (fields[0].equals("R") && fields.length == 6) {
        int off = Integer.parseInt(fields[1]);
        int type = Integer.parseInt(fields[2]);
        long addend = Long.parseLong(fields[3]);
        int dest = Integer.parseInt(fields[4]);
        if (off < 0 || off >= size || dest < -1 || dest >= size) {
          throw new IllegalArgumentException("Relocation outside native code");
        }
        int site = callSite(code, off, machine, type);
        if (site < 0) continue;
        Address at = base.add(site);
        Instruction insn = getInstructionAt(at);
        String mnemonic = insn == null ? "" : insn.getMnemonicString();
        if (insn == null || !(mnemonic.equalsIgnoreCase("CALL") || mnemonic.equalsIgnoreCase("BL")) ||
            insn.getLength() != (machine == 62 ? 5 : 4)) continue;

        String symbol = name(fields[5]);
        setEOLComment(at, String.format("AOT reloc +0x%x -> %s (type %d, addend %d)",
                                        off, symbol, type, addend));
        // The raw displacement may produce a flow reference to a placeholder.
        for (Reference ref : refs.getReferencesFrom(at)) {
          if (ref.getReferenceType().isCall() && ref.getSource() == SourceType.DEFAULT) {
            refs.delete(ref);
          }
        }
        if (dest < 0 || addend != (machine == 62 ? -4 : 0)) {
          unresolved++;
          continue;
        }
        Address target = base.add(dest);
        Reference ref = refs.addMemoryReference(at, target, RefType.UNCONDITIONAL_CALL,
                                               SourceType.USER_DEFINED, 0);
        refs.setPrimary(ref, true);
        calls++;
        Function caller = getFunctionContaining(at);
        Function callee = getFunctionAt(target);
        if (caller != null && callee != null && !caller.getName().startsWith("aot_func_") &&
            !callee.getName().startsWith("aot_func_")) {
          println(String.format("%s @ %s -> %s @ %s",
                                caller.getName(), at, callee.getName(), target));
        }
      } else {
        throw new IllegalArgumentException("Unknown sidecar record");
      }
    }
    println(String.format("aot_code %s, file offset 0x%x, %d bytes", base, fileOff, size));
    println(String.format("functions=%d internal call refs=%d unresolved call sites=%d",
                          functions, calls, unresolved));
  }
}
