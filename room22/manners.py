"""What the GNU tools say to --help, --version and to options they do not know.

shell.py asks here before it calls one of these tools, so not every tool has
to think of it. Each line: name | options with a value | other options |
usage | one sentence.
"""
import re

TOOLS = {}
TABLE = """
ls|ITw|aAbBcCdDfFgGhHiklLmnNopqQrRsStuUvxXZ1|[OPTION]... [FILE]...|List information about the FILEs (the current directory by default).
cat||AbeEnstTuv|[OPTION]... [FILE]...|Concatenate FILE(s) to standard output.
cp|St|abdfiHlLnPprRsTuvxZ|[OPTION]... [-T] SOURCE DEST|Copy SOURCE to DEST, or multiple SOURCE(s) to DIRECTORY.
mv|St|bfinTuvZ|[OPTION]... [-T] SOURCE DEST|Rename SOURCE to DEST, or move SOURCE(s) to DIRECTORY.
rm||fiIrRdv|[OPTION]... [FILE]...|Remove (unlink) the FILE(s).
ln|St|bdFfiLnPrsTv|[OPTION]... [-T] TARGET LINK_NAME|Create a link to TARGET with the name LINK_NAME.
mkdir|m|pvZ|[OPTION]... DIRECTORY...|Create the DIRECTORY(ies), if they do not already exist.
rmdir||pv|[OPTION]... DIRECTORY...|Remove the DIRECTORY(ies), if they are empty.
touch|drt|acfhm|[OPTION]... FILE...|Update the access and modification times of each FILE to the current time.
stat|c|LftZ|[OPTION]... FILE...|Display file or file system status.
du|BdtX|0abcDhHklLmPsSx|[OPTION]... [FILE]...|Summarize disk usage of the set of FILEs, recursively for directories.
df|BtTx|ahHiklPTv|[OPTION]... [FILE]...|Show information about the file system on which each FILE resides, or all file systems by default.
head|cn|qvz|[OPTION]... [FILE]...|Print the first 10 lines of each FILE to standard output.
tail|cns|fFqvz|[OPTION]... [FILE]...|Print the last 10 lines of each FILE to standard output.
wc||clmLw|[OPTION]... [FILE]...|Print newline, word, and byte counts for each FILE, and a total line if more than one FILE is specified.
sort|kotST|bdfgiMhnRrVcCmsuz|[OPTION]... [FILE]...|Write sorted concatenation of all FILE(s) to standard output.
uniq|fsw|cdDiuz|[OPTION]... [INPUT [OUTPUT]]|Filter adjacent matching lines from INPUT (or standard input), writing to OUTPUT (or standard output).
cut|bcdf|nsz|OPTION... [FILE]...|Print selected parts of lines from each FILE to standard output.
tr||cCdst|[OPTION]... SET1 [SET2]|Translate, squeeze, and/or delete characters from standard input, writing to standard output.
tac|s|br|[OPTION]... [FILE]...|Write each FILE to standard output, last line first.
tee||aip|[OPTION]... [FILE]...|Copy standard input to each FILE, and also to standard output.
nl|bdfhilnsvw|p|[OPTION]... [FILE]...|Write each FILE to standard output, with line numbers added.
paste|d|sz|[OPTION]... [FILE]...|Write lines consisting of the sequentially corresponding lines from each FILE, separated by TABs, to standard output.
fold|w|bs|[OPTION]... [FILE]...|Wrap input lines in each FILE, writing to standard output.
comm||123z|[OPTION]... FILE1 FILE2|Compare sorted files FILE1 and FILE2 line by line.
join|12aeojtv|iz|[OPTION]... FILE1 FILE2|For each pair of input lines with identical join fields, write a line to standard output.
base64|w|di|[OPTION]... [FILE]|Base64 encode or decode FILE, or standard input, to standard output.
base32|w|di|[OPTION]... [FILE]|Base32 encode or decode FILE, or standard input, to standard output.
md5sum||bctwz|[OPTION]... [FILE]...|Print or check MD5 (128-bit) checksums.
sha1sum||bctwz|[OPTION]... [FILE]...|Print or check SHA1 (160-bit) checksums.
sha256sum||bctwz|[OPTION]... [FILE]...|Print or check SHA256 (256-bit) checksums.
sha512sum||bctwz|[OPTION]... [FILE]...|Print or check SHA512 (512-bit) checksums.
readlink||femnqsvz|[OPTION]... FILE...|Print value of a symbolic link or canonical file name
realpath||eLmPqsz|[OPTION]... FILE...|Print the resolved absolute file name;
basename|s|az|NAME [SUFFIX]|Print NAME with any leading directory components removed.
dirname||z|[OPTION] NAME...|Output each NAME with its last non-slash component and trailing slashes removed;
uname||asnrvmpio|[OPTION]...|Print certain system information.  With no OPTION, same as -s.
id||aZgGnruz|[OPTION]... [USER]...|Print user and group information for each specified USER,
whoami|||[OPTION]...|Print the user name associated with the current effective user ID.
nproc|||[OPTION]...|Print the number of processing units available to the current process,
truncate|ros|c|OPTION... FILE...|Shrink or extend the size of each FILE to the specified size
split|abClnt|deuvx|[OPTION]... [FILE [PREFIX]]|Output pieces of FILE to PREFIXaa, PREFIXab, ...; default size is 1000 lines, and default PREFIX is 'x'.
shred|ns|fuvxz|[OPTION]... FILE...|Overwrite the specified FILE(s) repeatedly, in order to make it harder for even very expensive hardware probing to recover the data.
sync||df|[OPTION] [FILE]...|Synchronize cached writes to persistent storage
grep|ABCDdefmX|EFGPivwxcHhLlnoqrRsTUZzayuV0123456789Ib|[OPTION]... PATTERNS [FILE]...|Search for PATTERNS in each FILE.
gzip|bS|acdfhklLnNqrtvV123456789|[OPTION]... [FILE]...|Compress or uncompress FILEs (by default, compress FILES in-place).
"""
for _line in TABLE.strip().splitlines():
    _name, *_rest = _line.split('|')
    TOOLS[_name] = _rest
MEANING = {
    'ls': 'a, --all|do not ignore entries starting with .;A, --almost-all|do not list implied . and ..;d, --directory|list directories themselves, not their contents;h, --human-readable|with -l and -s, print sizes like 1K 234M 2G etc.;l|use a long listing format;r, --reverse|reverse order while sorting;R, --recursive|list subdirectories recursively;S|sort by file size, largest first;t|sort by modification time, newest first;1|list one file per line',
    'cp': 'a, --archive|same as -dR --preserve=all;f, --force|if an existing destination file cannot be opened, remove it and try again;i, --interactive|prompt before overwrite;n, --no-clobber|do not overwrite an existing file;R, -r, --recursive|copy directories recursively;u, --update|copy only when the SOURCE file is newer;v, --verbose|explain what is being done',
    'mv': 'f, --force|do not prompt before overwriting;i, --interactive|prompt before overwrite;n, --no-clobber|do not overwrite an existing file;u, --update|move only when the SOURCE file is newer;v, --verbose|explain what is being done',
    'rm': 'f, --force|ignore nonexistent files and arguments, never prompt;i|prompt before every removal;r, -R, --recursive|remove directories and their contents recursively;d, --dir|remove empty directories;v, --verbose|explain what is being done',
    'mkdir': 'm, --mode=MODE|set file mode (as in chmod), not a=rwx - umask;p, --parents|no error if existing, make parent directories as needed;v, --verbose|print a message for each created directory',
    'cat': 'A, --show-all|equivalent to -vET;b, --number-nonblank|number nonempty output lines, overrides -n;E, --show-ends|display $ at end of each line;n, --number|number all output lines;s, --squeeze-blank|suppress repeated empty output lines;T, --show-tabs|display TAB characters as ^I',
    'head': 'c, --bytes=[-]NUM|print the first NUM bytes of each file;n, --lines=[-]NUM|print the first NUM lines instead of the first 10;q, --quiet, --silent|never print headers giving file names;v, --verbose|always print headers giving file names',
    'tail': 'c, --bytes=[+]NUM|output the last NUM bytes;f, --follow|output appended data as the file grows;F|same as --follow=name --retry;n, --lines=[+]NUM|output the last NUM lines, instead of the last 10;q, --quiet, --silent|never output headers giving file names',
    'wc': 'c, --bytes|print the byte counts;m, --chars|print the character counts;l, --lines|print the newline counts;L, --max-line-length|print the maximum display width;w, --words|print the word counts',
    'sort': 'f, --ignore-case|fold lower case to upper case characters;h, --human-numeric-sort|compare human readable numbers (e.g., 2K 1G);n, --numeric-sort|compare according to string numerical value;r, --reverse|reverse the result of comparisons;k, --key=KEYDEF|sort via a key; KEYDEF gives location and type;t, --field-separator=SEP|use SEP instead of non-blank to blank transition;u, --unique|output only the first of an equal run',
    'uniq': 'c, --count|prefix lines by the number of occurrences;d, --repeated|only print duplicate lines, one for each group;i, --ignore-case|ignore differences in case when comparing;u, --unique|only print unique lines',
    'cut': 'b, --bytes=LIST|select only these bytes;c, --characters=LIST|select only these characters;d, --delimiter=DELIM|use DELIM instead of TAB for field delimiter;f, --fields=LIST|select only these fields;s, --only-delimited|do not print lines not containing delimiters',
    'grep': 'E, --extended-regexp|PATTERNS are extended regular expressions;F, --fixed-strings|PATTERNS are strings;i, --ignore-case|ignore case distinctions in patterns and data;w, --word-regexp|match only whole words;v, --invert-match|select non-matching lines;n, --line-number|print line number with output lines;o, --only-matching|show only nonempty parts of lines that match;r, --recursive|like --directories=recurse;l, --files-with-matches|print only names of FILEs with selected lines;c, --count|print only a count of selected lines per FILE;A, --after-context=NUM|print NUM lines of trailing context;B, --before-context=NUM|print NUM lines of leading context',
    'du': 'a, --all|write counts for all files, not just directories;b, --bytes|equivalent to --apparent-size --block-size=1;c, --total|produce a grand total;d, --max-depth=N|print the total for a directory only if it is N or fewer levels below;h, --human-readable|print sizes in human readable format (e.g., 1K 234M 2G);s, --summarize|display only a total for each argument',
    'df': 'a, --all|include pseudo, duplicate, inaccessible file systems;h, --human-readable|print sizes in powers of 1024 (e.g., 1023M);i, --inodes|list inode information instead of block usage;T, --print-type|print file system type',
}
OTHER = {'grep': ('grep', '3.4 3.7 3.6 3.1'), 'gzip': ('gzip', '1.10 1.10 1.10 1.9')}
VERSIONS = '8.30 8.32 8.32 8.30'
ORDER = ['ubuntu20', 'ubuntu22', 'debian11', 'rocky8']


def answer(sh, args, io):
    """The exit code when we answered here; None when the tool may work."""
    rule = TOOLS.get(args[0])
    if rule is None or len(args) < 2:
        return None
    values, letters, usage, about = rule
    name, i = args[0], 1
    while i < len(args):
        a = args[i]
        i += 1
        if a == '--':
            break
        if a == '--help':
            rows = [(('  -' + k).ljust(29), v) for k, _, v in (r.partition('|') for r in MEANING.get(name, '').split(';') if r)]
            io.out('Usage: %s %s\n%s\n\n%s%s' % (name, usage, about, 'Mandatory arguments to long options are mandatory for short options too.\n' if values else '', ''.join('%s %s\n' % (k if len(k) < 30 else k + '\n' + ' ' * 29, v) for k, v in rows)
                                             + '      --help                  display this help and exit\n      --version               output version information and exit\n\n') + (
                'Report bugs to: bug-grep@gnu.org\nGNU grep home page: <http://www.gnu.org/software/grep/>\n' if name == 'grep' else 'GNU coreutils online help: <https://www.gnu.org/software/coreutils/>\nFull documentation at: <https://www.gnu.org/software/coreutils/%s>\nor available locally via: info \'(coreutils) %s invocation\'\n' % (name, name)))
            return 0
        if a == '--version' or a == '-V' and name in OTHER:
            pack, all_ = OTHER.get(name, ('GNU coreutils', VERSIONS))
            at = ORDER.index(sh.world.system.id) if sh.world.system.id in ORDER else 2
            io.out('%s %s\nCopyright (C) 2020 Free Software Foundation, Inc.\nLicense GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.\nThis is free software: you are free to change and redistribute it.\nThere is NO WARRANTY, to the extent permitted by law.\n' % (
                '%s (%s)' % (name, pack if name not in OTHER else 'GNU grep') if name != 'gzip' else 'gzip', all_.split()[at]))
            return 0
        if a[:2] == '--':
            if not re.fullmatch(r'--[a-z][a-z0-9-]*(=.*)?', a, re.S) or a.partition('=')[0] in WRONG:
                return wrong(io, name, "unrecognized option '%s'" % a[:80], usage)
            continue
        if a[:1] != '-' or a == '-' or name in ('head', 'tail', 'fold', 'split') and re.match(r'-\d', a):
            continue
        for j, c in enumerate(a[1:], 2):
            if c in values:
                i += j == len(a)
                break
            if c not in letters:
                return wrong(io, name, "invalid option -- '%s'" % c, usage)
    return None


WRONG = {'--nope', '--foo', '--bar', '--test', '--asdf', '--list', '--info', '--show', '--long', '--h', '--hlep', '--helpp', '--ver', '--a', '--x'}


def wrong(io, name, what, usage):
    io.err('%s: %s\n%sTry \'%s --help\' for more information.\n' % (name, what, 'Usage: %s %s\n' % (name, usage) if name == 'grep' else '', name))
    return 2 if name in ('ls', 'grep', 'sort') else 1


# --- which options did a command not look at? ------------------------------------
RECENT = []                                  # (command, Flags) of the commands that run at this moment
# These change nothing that a visitor could see here.
FINE = {'rm': 'frRIiv', 'cp': 'afprRdvuLPin', 'mv': 'fvinu', 'ls': 'ABCFGHNQUbkmpqw', 'grep': 'aIsUzhH', 'apt': 'yqf', 'apt-get': 'yqf', 'yum': 'yq', 'dnf': 'yq', 'curl': 'fkLsSgN#4', 'wget': 'cNnqtTU4', 'ps': 'w', 'ping': 'nq4', 'mkdir': 'v', 'chmod': 'fvc',
        'chown': 'fvch', 'tar': 'pkmhPozjJ', 'gzip': 'fnq', 'gunzip': 'fnq', 'unzip': 'o', 'netstat': 'nW', 'ss': 'nO', 'sort': 's', 'free': 'w', 'nohup': '', 'ssh': 'TqnNfCxoi', 'scp': 'qtprCoif', 'nvidia-smi': 'qLlid format query-gpu query-compute-apps', 'pkill': 'e', 'killall': 'qw', 'useradd': 'r badname', 'systemctl': 'q', 'crontab': 'u', 'tail': 'F', 'base64': 'i', 'python3': 'uBIsS', 'bash': 'xle'}


class Flags(dict):
    """The options of one command. It knows which of them the command asked for."""
    __slots__ = 'asked',

    def __init__(self, *a):
        super().__init__(*a)
        self.asked = set()

    def __contains__(self, k):
        self.asked.add(k)
        return dict.__contains__(self, k)

    def get(self, k, other=None):
        self.asked.add(k)
        return dict.get(self, k, other)

    def __getitem__(self, k):
        self.asked.add(k)
        return dict.__getitem__(self, k)

    def __iter__(self):
        self.asked.update(dict.keys(self))
        return dict.__iter__(self)

    def items(self):
        self.asked.update(dict.keys(self))
        return dict.items(self)


def missed(name, mark):
    """The options that the command got and never asked for: we did as if."""
    out = []
    while len(RECENT) > mark:
        who, flags = RECENT.pop()
        if who == name:
            fine = FINE.get(name.rsplit('/', 1)[-1], '')
            out += [('-' if len(k) == 1 else '--') + k for k in dict.keys(flags) if k not in flags.asked and k not in fine]
    return ' '.join(sorted(set(out)))[:120]
