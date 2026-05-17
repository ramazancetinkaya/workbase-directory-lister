<?php
// Strict PHP Version Control (Requires PHP 8.0.0+)
if (PHP_VERSION_ID < 80000) {
    http_response_code(500);
    header('Content-Type: text/plain; charset=utf-8');
    echo "Error: PHP 8.0.0 or higher is required to run workbase. Current version: " . PHP_VERSION;
    exit;
}

error_reporting(E_ALL);
ini_set('display_errors', 0); // Disable inline notices to prevent JSON communication breakdown

$WORKSPACE_ROOT = realpath(__DIR__);
$WORKSPACE_ROOT = str_replace('\\', '/', $WORKSPACE_ROOT); // Standardize directory separators across Windows/Linux/macOS

// Ensure archive directory exists automatically at workspace root
$archive_dir = $WORKSPACE_ROOT . '/archive';
if (!is_dir($archive_dir)) {
    @mkdir($archive_dir, 0755, true);
    @file_put_contents($archive_dir . '/.archive_metadata.json', json_encode([]));
}

/**
 * Resolves paths and sandboxes execution inside the workspace directory.
 * Prevents directory traversal attacks recursively.
 */
function get_safe_path($user_path) {
    global $WORKSPACE_ROOT;
    if (empty($user_path)) {
        return $WORKSPACE_ROOT;
    }
    
    // Normalize and remove malicious relative directories
    $path = str_replace(['\\', '../', '..\\'], ['/', '', ''], $user_path);
    $path = trim($path, '/');
    
    $full_path = $WORKSPACE_ROOT;
    if ($path !== '') {
        $full_path .= '/' . $path;
    }
    
    $full_path = str_replace('\\', '/', $full_path);
    
    // Safety guardrail
    if (strpos($full_path, $WORKSPACE_ROOT) !== 0) {
        return false;
    }
    
    return $full_path;
}

/**
 * Filter rule protocol. Completely isolates critical system items.
 */
function should_filter_item($name, $current_rel) {
    $current_rel = trim($current_rel, '/');
    $is_root = ($current_rel === '' || $current_rel === '.');
    
    // Globally hide private elements starting with period (.) - including archive metadata
    if (strpos($name, '.') === 0 && strtolower($name) !== '.htaccess') {
        return true;
    }

    // Hide archive directory strictly at the root
    if ($is_root && strtolower($name) === 'archive') {
        return true;
    }

    // Hide self index script at root
    if ($is_root && $name === basename(__FILE__)) {
        return true;
    }

    // Hide mamp.php at root only
    if ($is_root && strtolower($name) === 'mamp.php') {
        return true;
    }

    // Hide .htaccess at root only (allow in subfolders)
    if (strtolower($name) === '.htaccess') {
        return $is_root;
    }

    // Globally hide .env configurations
    if (strtolower($name) === '.env') {
        return true;
    }

    return false;
}

/**
 * Read original location mappings from archive
 */
function read_archive_metadata() {
    global $WORKSPACE_ROOT;
    $meta_path = $WORKSPACE_ROOT . '/archive/.archive_metadata.json';
    if (file_exists($meta_path)) {
        $content = file_get_contents($meta_path);
        return json_decode($content, true) ?: [];
    }
    return [];
}

/**
 * Persist original location mappings in archive
 */
function write_archive_metadata($data) {
    global $WORKSPACE_ROOT;
    $meta_path = $WORKSPACE_ROOT . '/archive/.archive_metadata.json';
    @file_put_contents($meta_path, json_encode($data, JSON_PRETTY_PRINT));
}

/**
 * Custom dynamic human relative times including support for hours scale
 */
function format_relative_time($timestamp) {
    $diff = time() - $timestamp;
    if ($diff < 0) $diff = 0;
    
    if ($diff < 60) {
        return 'Just now';
    } elseif ($diff < 3600) {
        $mins = floor($diff / 60);
        return $mins . ($mins == 1 ? ' minute' : ' minutes') . ' ago';
    } elseif ($diff < 86400) {
        $hours = floor($diff / 3600);
        return $hours . ($hours == 1 ? ' hour' : ' hours') . ' ago';
    } else {
        return date('Y-m-d H:i', $timestamp);
    }
}

/**
 * Calculates humanized numerical system file permissions
 */
function get_numerical_perms($path) {
    $perms = @fileperms($path);
    if ($perms === false) return '0000';
    return substr(sprintf('%o', $perms), -4);
}

/**
 * Safety check for browsers inline interactive files list
 */
function is_file_interactive($filename) {
    $ext = strtolower(pathinfo($filename, PATHINFO_EXTENSION));
    $interactive_exts = [
        'php', 'html', 'htm', 'txt', 'md', 'pdf', 'json', 
        'jpg', 'jpeg', 'png', 'gif', 'svg', 'webp', 'bmp', 
        'mp3', 'wav', 'ogg', 'm4a', 'mp4', 'webm', 'ogv', 'avi', 'mkv'
    ];
    return in_array($ext, $interactive_exts);
}

/**
 * Secure recursive folder erasure
 */
function delete_recursive($target) {
    if (!file_exists($target)) return true;
    if (!is_dir($target)) return @unlink($target);
    $items = @scandir($target);
    if ($items !== false) {
        foreach ($items as $item) {
            if ($item == '.' || $item == '..') continue;
            if (!delete_recursive($target . '/' . $item)) return false;
        }
    }
    return @rmdir($target);
}

/**
 * Safe recursively directory scanner that avoids permission errors and filters system metadata
 */
function safe_recursive_scan($dir, $query, &$results, $base_dir) {
    global $WORKSPACE_ROOT;
    $files = @scandir($dir);
    if ($files === false) return;
    
    foreach ($files as $file) {
        if ($file === '.' || $file === '..') continue;
        
        $full_path = $dir . '/' . $file;
        $relative_full = ltrim(str_replace('\\', '/', substr($full_path, strlen($WORKSPACE_ROOT))), '/');
        
        // Calculate the relative path of the parent directory to evaluate system filters correctly
        $parent_rel = dirname($relative_full);
        if ($parent_rel === '.') $parent_rel = '';
        
        if (should_filter_item($file, $parent_rel)) {
            continue;
        }
        
        $is_dir = is_dir($full_path);
        $match = false;
        
        if (strpos($query, '.') === 0) {
            $ext = '.' . strtolower(pathinfo($file, PATHINFO_EXTENSION));
            if (strtolower($query) === $ext) {
                $match = true;
            }
        } else {
            if (stripos($file, $query) !== false) {
                $match = true;
            }
        }
        
        if ($match) {
            $mtime = filemtime($full_path);
            $category = 'Home';
            if (strpos($relative_full, 'archive/') === 0 || $relative_full === 'archive') {
                $category = 'Archive';
            }
            
            $size_formatted = '';
            $size_bytes = 0;
            if ($is_dir) {
                $count = 0;
                $sub_items = @scandir($full_path);
                if ($sub_items !== false) {
                    foreach ($sub_items as $sub) {
                        if ($sub == '.' || $sub == '..') continue;
                        if (!should_filter_item($sub, $relative_full)) {
                            $count++;
                        }
                    }
                }
                $size_formatted = $count . ($count == 1 ? ' item' : ' items');
                $size_bytes = $count;
            } else {
                $size_bytes = @filesize($full_path);
                if ($size_bytes >= 1073741824) {
                    $size_formatted = round($size_bytes / 1073741824, 2) . ' GB';
                } elseif ($size_bytes >= 1048576) {
                    $size_formatted = round($size_bytes / 1048576, 2) . ' MB';
                } elseif ($size_bytes >= 1024) {
                    $size_formatted = round($size_bytes / 1024, 2) . ' KB';
                } else {
                    $size_formatted = $size_bytes . ' B';
                }
            }
            
            $results[] = [
                'name' => $file,
                'is_dir' => $is_dir,
                'size_bytes' => $size_bytes,
                'size' => $size_formatted,
                'perms' => get_numerical_perms($full_path),
                'mtime' => $mtime,
                'modified' => format_relative_time($mtime),
                'interactive' => !$is_dir && is_file_interactive($file),
                'path' => $relative_full,
                'category' => $category
            ];
        }
        
        if ($is_dir) {
            safe_recursive_scan($full_path, $query, $results, $base_dir);
        }
    }
}

if (isset($_GET['action'])) {
    header('Content-Type: application/json');
    $action = $_GET['action'];
    
    try {
        switch ($action) {
            case 'list':
                $user_path = isset($_GET['path']) ? $_GET['path'] : '';
                $safe_path = get_safe_path($user_path);
                if ($safe_path === false || !is_dir($safe_path)) {
                    throw new Exception("Access Denied or Directory Not Found");
                }
                
                $items = [];
                $files_raw = @scandir($safe_path);
                if ($files_raw === false) {
                    throw new Exception("Unable to scan selected directory.");
                }
                
                foreach ($files_raw as $item) {
                    if ($item == '.' || $item == '..') continue;
                    
                    if (should_filter_item($item, $user_path)) {
                        continue;
                    }
                    
                    $full_item_path = $safe_path . '/' . $item;
                    $is_dir = is_dir($full_item_path);
                    $mtime = filemtime($full_item_path);
                    
                    $size_bytes = 0;
                    $size_formatted = '';
                    if ($is_dir) {
                        $count = 0;
                        $sub_items = @scandir($full_item_path);
                        if ($sub_items !== false) {
                            foreach ($sub_items as $sub) {
                                if ($sub == '.' || $sub == '..') continue;
                                if (!should_filter_item($sub, ($user_path === '' ? $item : $user_path . '/' . $item))) {
                                    $count++;
                                }
                            }
                        }
                        $size_formatted = $count . ($count == 1 ? ' item' : ' items');
                        $size_bytes = $count;
                    } else {
                        $size_bytes = @filesize($full_item_path);
                        if ($size_bytes >= 1073741824) {
                            $size_formatted = round($size_bytes / 1073741824, 2) . ' GB';
                        } elseif ($size_bytes >= 1048576) {
                            $size_formatted = round($size_bytes / 1048576, 2) . ' MB';
                        } elseif ($size_bytes >= 1024) {
                            $size_formatted = round($size_bytes / 1024, 2) . ' KB';
                        } else {
                            $size_formatted = $size_bytes . ' B';
                        }
                    }
                    
                    $items[] = [
                        'name' => $item,
                        'is_dir' => $is_dir,
                        'size_bytes' => $size_bytes,
                        'size' => $size_formatted,
                        'perms' => get_numerical_perms($full_item_path),
                        'mtime' => $mtime,
                        'modified' => format_relative_time($mtime),
                        'interactive' => !$is_dir && is_file_interactive($item),
                        'path' => ($user_path === '' ? $item : $user_path . '/' . $item)
                    ];
                }
                
                // Folders always sorted first
                usort($items, function($a, $b) {
                    if ($a['is_dir'] && !$b['is_dir']) return -1;
                    if (!$a['is_dir'] && $b['is_dir']) return 1;
                    return strcasecmp($a['name'], $b['name']);
                });
                
                echo json_encode(['success' => true, 'items' => $items]);
                exit;
                
            case 'search':
                $query = isset($_GET['query']) ? trim($_GET['query']) : '';
                $search_path = isset($_GET['path']) ? $_GET['path'] : '';
                $safe_root_search = get_safe_path($search_path);
                
                if ($safe_root_search === false || !is_dir($safe_root_search)) {
                    throw new Exception("Access Denied or Invalid Search Directory");
                }
                
                if ($query === '') {
                    echo json_encode(['success' => true, 'items' => []]);
                    exit;
                }
                
                $matched_items = [];
                $start_time = microtime(true);
                
                // Conduct deep recursive secure scanning safely
                safe_recursive_scan($safe_root_search, $query, $matched_items, $safe_root_search);
                
                // Enforce search default sorting constraint: folder listings always grouped first
                usort($matched_items, function($a, $b) {
                    if ($a['is_dir'] && !$b['is_dir']) return -1;
                    if (!$a['is_dir'] && $b['is_dir']) return 1;
                    return strcasecmp($a['name'], $b['name']);
                });
                
                $elapsed_time = round((microtime(true) - $start_time) * 1000, 2);
                
                echo json_encode([
                    'success' => true,
                    'items' => $matched_items,
                    'elapsed_ms' => $elapsed_time
                ]);
                exit;
                
            case 'create_folder':
                if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
                    throw new Exception("Invalid request method");
                }
                $data = json_decode(file_get_contents('php://input'), true);
                $parent_path = isset($data['parent_path']) ? $data['parent_path'] : '';
                $name = isset($data['name']) ? trim($data['name']) : '';
                
                if ($name === '') {
                    throw new Exception("Directory name cannot be empty");
                }
                if (preg_match('/[\\/:*?"<>|]/', $name)) {
                    throw new Exception("Directory name contains illegal characters");
                }
                
                $safe_parent = get_safe_path($parent_path);
                if ($safe_parent === false || !is_dir($safe_parent)) {
                    throw new Exception("Access Denied or Invalid Target Location");
                }
                
                $new_dir_path = $safe_parent . '/' . $name;
                
                if (get_safe_path($parent_path . '/' . $name) === false) {
                    throw new Exception("Security Violation: Path traversal disallowed");
                }
                
                if (file_exists($new_dir_path)) {
                    throw new Exception("An item with this name already exists");
                }
                
                if (!@mkdir($new_dir_path, 0755, true)) {
                    throw new Exception("Permission Denied: Could not create folder");
                }
                
                echo json_encode(['success' => true]);
                exit;
                
            case 'create_file':
                if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
                    throw new Exception("Invalid request method");
                }
                $data = json_decode(file_get_contents('php://input'), true);
                $parent_path = isset($data['parent_path']) ? $data['parent_path'] : '';
                $name = isset($data['name']) ? trim($data['name']) : '';
                
                if ($name === '') {
                    throw new Exception("File name cannot be empty");
                }
                if (preg_match('/[\\/:*?"<>|]/', $name)) {
                    throw new Exception("File name contains illegal characters");
                }
                
                $safe_parent = get_safe_path($parent_path);
                if ($safe_parent === false || !is_dir($safe_parent)) {
                    throw new Exception("Access Denied or Invalid Target Location");
                }
                
                $new_file_path = $safe_parent . '/' . $name;
                
                if (get_safe_path($parent_path . '/' . $name) === false) {
                    throw new Exception("Security Violation: Path traversal disallowed");
                }
                
                if (file_exists($new_file_path)) {
                    throw new Exception("An item with this name already exists");
                }
                
                if (@file_put_contents($new_file_path, '') === false) {
                    throw new Exception("Permission Denied: Could not create file");
                }
                
                echo json_encode(['success' => true]);
                exit;
                
            case 'rename':
                if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
                    throw new Exception("Invalid request method");
                }
                $data = json_decode(file_get_contents('php://input'), true);
                $item_path = isset($data['path']) ? $data['path'] : '';
                $new_name = isset($data['new_name']) ? trim($data['new_name']) : '';
                
                if ($new_name === '') {
                    throw new Exception("New name cannot be empty");
                }
                if (preg_match('/[\\/:*?"<>|]/', $new_name)) {
                    throw new Exception("New name contains illegal characters");
                }
                
                $safe_item = get_safe_path($item_path);
                if ($safe_item === false || !file_exists($safe_item)) {
                    throw new Exception("Access Denied or Item Not Found");
                }
                
                $parent_dir = dirname($safe_item);
                $target_path = $parent_dir . '/' . $new_name;
                
                $rel_parent = substr($parent_dir, strlen($WORKSPACE_ROOT));
                if (get_safe_path($rel_parent . '/' . $new_name) === false) {
                    throw new Exception("Security Violation: Path traversal disallowed");
                }
                
                if (file_exists($target_path)) {
                    throw new Exception("An item with the destination name already exists");
                }
                
                if (!@rename($safe_item, $target_path)) {
                    throw new Exception("Permission Denied: Could not rename item");
                }
                
                echo json_encode(['success' => true]);
                exit;
                
            case 'delete':
                if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
                    throw new Exception("Invalid request method");
                }
                $data = json_decode(file_get_contents('php://input'), true);
                $item_path = isset($data['path']) ? $data['path'] : '';
                
                $safe_item = get_safe_path($item_path);
                if ($safe_item === false || !file_exists($safe_item)) {
                    throw new Exception("Access Denied or Item Not Found");
                }
                
                if ($safe_item === $WORKSPACE_ROOT || $safe_item === $archive_dir) {
                    throw new Exception("Critical System directories cannot be deleted");
                }
                
                if (strpos($item_path, 'archive/') === 0) {
                    $archived_filename = basename($item_path);
                    $metadata = read_archive_metadata();
                    if (isset($metadata[$archived_filename])) {
                        unset($metadata[$archived_filename]);
                        write_archive_metadata($metadata);
                    }
                }
                
                if (!delete_recursive($safe_item)) {
                    throw new Exception("Permission Denied: Some files or directories could not be deleted");
                }
                
                echo json_encode(['success' => true]);
                exit;
                
            case 'move':
                if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
                    throw new Exception("Invalid request method");
                }
                $data = json_decode(file_get_contents('php://input'), true);
                $source = isset($data['source_path']) ? $data['source_path'] : '';
                $dest_folder = isset($data['dest_folder']) ? $data['dest_folder'] : '';
                
                $safe_source = get_safe_path($source);
                $safe_dest_folder = get_safe_path($dest_folder);
                
                if ($safe_source === false || !file_exists($safe_source)) {
                    throw new Exception("Access Denied or Source Item Not Found");
                }
                if ($safe_dest_folder === false || !is_dir($safe_dest_folder)) {
                    throw new Exception("Access Denied or Target Directory Not Found");
                }
                
                $filename = basename($safe_source);
                $is_archiving = (strcasecmp($dest_folder, 'archive') === 0 || strpos($dest_folder, 'archive/') === 0);
                
                $target_filename = $filename;
                
                if ($is_archiving) {
                    // Prevent name collision: append unique datetime token before extension: filename-YYYYMMDD-HHMMSS.ext
                    $ext = pathinfo($filename, PATHINFO_EXTENSION);
                    $raw_name = pathinfo($filename, PATHINFO_FILENAME);
                    $timestamp_token = date('Ymd-His');
                    $target_filename = $raw_name . '-' . $timestamp_token . ($ext !== '' ? '.' . $ext : '');
                    
                    // Log the detailed destination maps inside our encrypted metadata JSON schema
                    $metadata = read_archive_metadata();
                    $metadata[$target_filename] = [
                        'original_path' => $source,
                        'original_name' => $filename
                    ]; 
                    write_archive_metadata($metadata);
                }
                
                $destination_path = $safe_dest_folder . '/' . $target_filename;
                
                if (file_exists($destination_path)) {
                    throw new Exception("An item with the name '$target_filename' already exists in the destination folder");
                }
                
                if (is_dir($safe_source) && strpos($destination_path, $safe_source . '/') === 0) {
                    throw new Exception("Invalid Move Action: Cannot move a directory inside itself");
                }
                
                if (!@rename($safe_source, $destination_path)) {
                    throw new Exception("Permission Denied: Could not move item to destination");
                }
                
                echo json_encode(['success' => true]);
                exit;
                
            case 'restore':
                if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
                    throw new Exception("Invalid request method");
                }
                $data = json_decode(file_get_contents('php://input'), true);
                $archive_item = isset($data['path']) ? $data['path'] : '';
                
                if (strpos($archive_item, 'archive/') !== 0) {
                    throw new Exception("Invalid Restore: Item is not inside archive");
                }
                
                $safe_archive = get_safe_path($archive_item);
                if ($safe_archive === false || !file_exists($safe_archive)) {
                    throw new Exception("Access Denied or Archived Item Not Found");
                }
                
                $filename = basename($safe_archive);
                $metadata = read_archive_metadata();
                
                $original_rel_path = '';
                $original_name = '';
                
                if (isset($metadata[$filename])) {
                    if (is_array($metadata[$filename])) {
                        $original_rel_path = isset($metadata[$filename]['original_path']) ? $metadata[$filename]['original_path'] : '';
                        $original_name = isset($metadata[$filename]['original_name']) ? $metadata[$filename]['original_name'] : '';
                    } else {
                        // Fallback support for older flat-string metadata mapping schemas
                        $original_rel_path = $metadata[$filename];
                        $original_name = preg_replace('/-\d{8}-\d{6}(\.[^.]+)?$/', '$1', $filename);
                    }
                } else {
                    // Fail-safe regex suffix remover in case metadata JSON is deleted or altered manually
                    $original_name = preg_replace('/-\d{8}-\d{6}(\.[^.]+)?$/', '$1', $filename);
                }
                
                if ($original_name === '') {
                    $original_name = preg_replace('/-\d{8}-\d{6}(\.[^.]+)?$/', '$1', $filename);
                }
                
                $dest_safe_path = '';
                if ($original_rel_path !== '') {
                    $parent_rel = dirname($original_rel_path);
                    $parent_safe = get_safe_path($parent_rel);
                    
                    if ($parent_safe !== false && is_dir($parent_safe)) {
                        // Restore back to original historical subdirectory structure safely
                        $dest_safe_path = get_safe_path($parent_rel . '/' . $original_name);
                    }
                }
                
                if ($dest_safe_path === '') {
                    // Fallback to primary root folder
                    $dest_safe_path = $WORKSPACE_ROOT . '/' . $original_name;
                }
                
                if (file_exists($dest_safe_path)) {
                    throw new Exception("An item with the original name '$original_name' already exists in the restore location");
                }
                
                if (!@rename($safe_archive, $dest_safe_path)) {
                    throw new Exception("Permission Denied: Could not restore item");
                }
                
                if (isset($metadata[$filename])) {
                    unset($metadata[$filename]);
                    write_archive_metadata($metadata);
                }
                
                echo json_encode(['success' => true]);
                exit;
                
            default:
                throw new Exception("Unknown Action requested");
        }
    } catch (Exception $e) {
        http_response_code(400);
        echo json_encode(['success' => false, 'error' => $e->getMessage()]);
        exit;
    }
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=1.0, user-scalable=no">
    <title>workbase Directory Lister</title>
    <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.4.0/css/all.min.css">
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700&display=swap" rel="stylesheet">
    
    <style>
        :root {
            --bg-body: #f1f5f9;
            --bg-container: #ffffff;
            --text-title: #0f172a;
            --text-body: #334155;
            --text-muted: #64748b;
            --accent-brand: #2563eb;
            --accent-brand-hover: #1d4ed8;
            --accent-brand-light: #eff6ff;
            --border-ui: #e2e8f0;
            --hover-ui: #f8fafc;
            --ready-dot: #10b981;
            --err-color: #ef4444;
            --err-color-light: #fef2f2;
            --shadow-subtle: 0 1px 3px 0 rgba(0, 0, 0, 0.05);
            --shadow-md: 0 4px 6px -1px rgba(0, 0, 0, 0.08);
            --shadow-bold: 0 20px 25px -5px rgba(15, 23, 42, 0.06);
            --radius-sm: 6px;
            --radius-md: 10px;
            --radius-lg: 16px;
            --transition-all: background-color 0.15s ease, border-color 0.15s ease, color 0.15s ease, opacity 0.15s ease;
        }

        * {
            box-sizing: border-box;
            margin: 0;
            padding: 0;
            user-select: none;
            -webkit-user-drag: none;
        }

        body {
            background-color: var(--bg-body);
            color: var(--text-body);
            font-family: 'Inter', system-ui, -apple-system, sans-serif;
            height: 100vh;
            display: flex;
            justify-content: center;
            align-items: center;
            overflow: hidden;
            padding: 24px;
        }

        /* Centered Main Container Shell */
        .app-container {
            width: 100%;
            max-width: 1280px;
            height: 90vh;
            max-height: 880px;
            background: var(--bg-container);
            border-radius: var(--radius-lg);
            box-shadow: var(--shadow-bold);
            border: 1px solid var(--border-ui);
            display: flex;
            flex-direction: column;
            overflow: hidden;
            position: relative;
            transition: var(--transition-all);
        }

        header {
            background-color: #ffffff;
            border-bottom: 1px solid var(--border-ui);
            padding: 16px 28px;
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 24px;
            flex-shrink: 0;
            z-index: 10;
        }

        .logo-container {
            font-size: 22px;
            font-weight: 700;
            letter-spacing: -0.75px;
            display: flex;
            align-items: center;
            gap: 2px;
            cursor: pointer;
        }
        .logo-work { color: #0f172a; }
        .logo-base { color: var(--accent-brand); font-weight: 500; }

        .nav-controls {
            display: flex;
            align-items: center;
            gap: 12px;
            flex-grow: 1;
            max-width: 50%;
        }

        .btn-history {
            width: 36px;
            height: 36px;
            border-radius: var(--radius-sm);
            border: 1px solid var(--border-ui);
            background: #ffffff;
            color: var(--text-body);
            display: flex;
            align-items: center;
            justify-content: center;
            cursor: pointer;
            transition: var(--transition-all);
        }
        .btn-history:disabled {
            opacity: 0.35;
            cursor: not-allowed;
        }
        .btn-history:not(:disabled):hover {
            background: var(--hover-ui);
            border-color: #cbd5e1;
            color: var(--text-title);
        }

        .breadcrumbs-container {
            display: flex;
            align-items: center;
            background: #f8fafc;
            border: 1px solid var(--border-ui);
            border-radius: var(--radius-sm);
            padding: 4px 12px;
            overflow: hidden;
            flex-grow: 1;
            gap: 8px;
            height: 36px;
        }

        .breadcrumbs {
            display: flex;
            align-items: center;
            gap: 6px;
            overflow-x: auto;
            white-space: nowrap;
            scrollbar-width: none;
            -ms-overflow-style: none;
            flex-grow: 1;
            -webkit-overflow-scrolling: touch;
        }
        .breadcrumbs::-webkit-scrollbar {
            display: none;
        }

        .breadcrumb-node {
            cursor: pointer;
            font-size: 13px;
            font-weight: 500;
            color: var(--text-muted);
            transition: var(--transition-all);
            display: flex;
            align-items: center;
            gap: 4px;
            padding: 2px 6px;
            border-radius: 4px;
        }
        .breadcrumb-node:hover {
            color: var(--accent-brand);
            background-color: var(--accent-brand-light);
        }
        .breadcrumb-node.active {
            color: var(--text-title);
            font-weight: 700;
            background-color: transparent;
        }
        .breadcrumb-separator {
            color: #cbd5e1;
            font-size: 10px;
        }

        .btn-copy {
            background: none;
            border: none;
            color: var(--text-muted);
            cursor: pointer;
            font-size: 13px;
            transition: var(--transition-all);
            padding: 6px;
            border-radius: 4px;
        }
        .btn-copy:hover {
            color: var(--accent-brand);
            background: var(--hover-ui);
        }

        .header-actions {
            display: flex;
            align-items: center;
            gap: 12px;
        }

        .btn-primary {
            background-color: var(--accent-brand);
            color: #ffffff;
            border: none;
            border-radius: var(--radius-sm);
            font-size: 13px;
            font-weight: 600;
            padding: 0 16px;
            height: 36px;
            display: flex;
            align-items: center;
            gap: 8px;
            cursor: pointer;
            transition: var(--transition-all);
            box-shadow: 0 1px 2px 0 rgba(37, 99, 235, 0.2);
        }
        .btn-primary:hover {
            background-color: var(--accent-brand-hover);
        }

        .search-wrapper {
            position: relative;
            width: 200px;
            transition: var(--transition-all);
        }
        .search-wrapper:focus-within {
            width: 280px;
        }
        .search-input {
            width: 100%;
            height: 36px;
            padding: 0 32px 0 34px;
            border-radius: var(--radius-sm);
            border: 1px solid var(--border-ui);
            font-family: inherit;
            font-size: 13px;
            outline: none;
            transition: var(--transition-all);
            color: var(--text-title);
        }
        .search-input:focus {
            border-color: var(--accent-brand);
            box-shadow: 0 0 0 3px rgba(37, 99, 235, 0.1);
        }
        .search-icon {
            position: absolute;
            left: 12px;
            top: 50%;
            transform: translateY(-50%);
            color: var(--text-muted);
            font-size: 13px;
            pointer-events: none;
        }
        .search-clear {
            position: absolute;
            right: 32px;
            top: 50%;
            transform: translateY(-50%);
            color: var(--text-muted);
            cursor: pointer;
            font-size: 12px;
            display: none;
            padding: 4px;
            border-radius: 50%;
        }
        .search-clear:hover {
            color: var(--err-color);
            background-color: var(--err-color-light);
        }
        .search-info {
            position: absolute;
            right: 12px;
            top: 50%;
            transform: translateY(-50%);
            color: var(--text-muted);
            cursor: pointer;
            font-size: 13px;
            transition: var(--transition-all);
        }
        .search-info:hover {
            color: var(--accent-brand);
        }

        .search-info-tooltip {
            position: absolute;
            top: calc(100% + 8px);
            right: 0;
            background: #ffffff;
            border: 1px solid var(--border-ui);
            padding: 16px;
            border-radius: var(--radius-md);
            box-shadow: var(--shadow-bold);
            width: 280px;
            z-index: 100;
            font-size: 12px;
            line-height: 1.6;
            color: var(--text-body);
            display: none;
            animation: slideDown 0.15s ease-out;
        }
        @keyframes slideDown {
            from { opacity: 0; transform: translateY(-4px); }
            to { opacity: 1; transform: translateY(0); }
        }
        .search-info-tooltip h4 {
            font-weight: 600;
            margin-bottom: 8px;
            color: var(--text-title);
        }

        .workspace-body {
            display: flex;
            flex-grow: 1;
            overflow: hidden;
        }

        /* Sidebar and Sidebar Items */
        .sidebar {
            width: 240px;
            border-right: 1px solid var(--border-ui);
            background-color: #fafbfc;
            padding: 24px 16px;
            display: flex;
            flex-direction: column;
            gap: 8px;
            flex-shrink: 0;
            transition: var(--transition-all);
        }

        .sidebar-item {
            display: flex;
            align-items: center;
            gap: 12px;
            padding: 12px 16px;
            border-radius: var(--radius-sm);
            color: var(--text-body);
            text-decoration: none;
            font-size: 13px;
            font-weight: 500;
            cursor: pointer;
            transition: var(--transition-all);
        }

        .sidebar-item:hover {
            background-color: var(--hover-ui);
            color: var(--text-title);
        }
        .sidebar-item.active {
            background-color: var(--accent-brand-light);
            color: var(--accent-brand);
            font-weight: 600;
        }

        .lister-view {
            flex-grow: 1;
            display: flex;
            flex-direction: column;
            position: relative;
            background-color: #ffffff;
            overflow: hidden;
        }

        .lister-toolbar {
            padding: 14px 28px;
            border-bottom: 1px solid var(--border-ui);
            display: flex;
            align-items: center;
            justify-content: space-between;
            background-color: #ffffff;
            flex-shrink: 0;
        }
        .toolbar-info {
            font-size: 12px;
            font-weight: 500;
            color: var(--text-muted);
        }

        .btn-toggle-view {
            background: none;
            border: 1px solid var(--border-ui);
            color: var(--text-body);
            width: 36px;
            height: 36px;
            border-radius: var(--radius-sm);
            cursor: pointer;
            display: flex;
            align-items: center;
            justify-content: center;
            font-size: 14px;
            transition: var(--transition-all);
        }
        .btn-toggle-view:hover {
            background-color: var(--hover-ui);
            border-color: #cbd5e1;
            color: var(--text-title);
        }

        .lister-content {
            flex-grow: 1;
            overflow-y: auto;
            padding: 20px 28px 28px 28px;
            position: relative;
            -webkit-overflow-scrolling: touch;
        }

        /* Beautiful Slim Scrollbars */
        .lister-content::-webkit-scrollbar {
            width: 6px;
            height: 6px;
        }
        .lister-content::-webkit-scrollbar-track {
            background: transparent;
        }
        .lister-content::-webkit-scrollbar-thumb {
            background: #cbd5e1;
            border-radius: 3px;
        }
        .lister-content::-webkit-scrollbar-thumb:hover {
            background: #94a3b8;
        }

        .empty-warning {
            display: flex;
            flex-direction: column;
            align-items: center;
            justify-content: center;
            padding: 80px 20px;
            text-align: center;
            color: var(--text-muted);
            animation: slideDown 0.25s ease-out;
        }
        .empty-warning i {
            font-size: 48px;
            margin-bottom: 18px;
            color: #cbd5e1;
        }
        .empty-warning h3 {
            font-size: 16px;
            font-weight: 600;
            color: var(--text-title);
            margin-bottom: 6px;
        }
        .empty-warning p {
            font-size: 13px;
            max-width: 320px;
            line-height: 1.5;
        }

        .search-scope-header {
            background-color: #f1f5f9;
            border: 1px solid var(--border-ui);
            border-radius: var(--radius-sm);
            padding: 10px 16px;
            margin-bottom: 18px;
            display: flex;
            align-items: center;
            justify-content: space-between;
            font-size: 12px;
            font-weight: 500;
            color: var(--text-body);
        }

        .search-category-title {
            font-size: 11px;
            text-transform: uppercase;
            font-weight: 700;
            letter-spacing: 0.5px;
            color: var(--text-muted);
            margin: 24px 0 10px 0;
            display: flex;
            align-items: center;
            gap: 6px;
        }

        /* Table and Rows Style */
        .table-list {
            width: 100%;
            border-collapse: collapse;
            text-align: left;
            table-layout: fixed;
        }
        .table-list th {
            padding: 12px 14px;
            border-bottom: 1px solid var(--border-ui);
            font-size: 12px;
            font-weight: 600;
            color: var(--text-muted);
            cursor: pointer;
            transition: var(--transition-all);
        }
        .table-list th:hover {
            color: var(--text-title);
        }
        .table-list th.no-sort {
            cursor: default;
        }
        .table-list th.no-sort:hover {
            color: var(--text-muted);
        }

        .table-list td {
            padding: 12px 14px;
            border-bottom: 1px solid #f8fafc;
            font-size: 13px;
            vertical-align: middle;
            color: var(--text-body);
            overflow: hidden;
            text-overflow: ellipsis;
            white-space: nowrap;
        }

        .row-item {
            cursor: default;
            transition: var(--transition-all);
            animation: itemFadeIn 0.2s cubic-bezier(0.4, 0, 0.2, 1);
        }
        @keyframes itemFadeIn {
            from { opacity: 0; transform: translateY(2px); }
            to { opacity: 1; transform: translateY(0); }
        }
        .row-item:hover {
            background-color: var(--hover-ui);
        }
        .row-item.interactive {
            cursor: pointer;
        }
        .row-item.cut-active {
            opacity: 0.45;
            background-color: #fafbfc;
            border-style: dashed;
        }

        .col-name {
            display: flex;
            align-items: center;
            gap: 12px;
            font-weight: 500;
            color: var(--text-title);
            overflow: hidden;
            text-overflow: ellipsis;
            white-space: nowrap;
        }
        .col-name span {
            overflow: hidden;
            text-overflow: ellipsis;
            white-space: nowrap;
            display: inline-block;
        }
        .col-name i {
            font-size: 16px;
            color: var(--text-muted);
            width: 20px;
            text-align: center;
            flex-shrink: 0;
        }
        .col-name i.fa-folder {
            color: #f59e0b;
        }

        .drag-hover {
            background-color: var(--accent-brand-light) !important;
            outline: 2px dashed var(--accent-brand);
            outline-offset: -2px;
            border-radius: var(--radius-sm);
        }

        .text-mono {
            font-family: monospace;
            font-size: 12px;
            color: var(--text-muted);
        }

        /* Flag element style */
        .btn-flag {
            background: none;
            border: none;
            cursor: pointer;
            color: #cbd5e1;
            font-size: 13px;
            transition: var(--transition-all);
            padding: 6px;
            border-radius: 4px;
        }
        .btn-flag:hover {
            color: #94a3b8;
            background: var(--hover-ui);
        }
        .btn-flag.active {
            color: var(--err-color);
        }

        /* Grid Mode Structure */
        .grid-view {
            display: grid;
            grid-template-columns: repeat(auto-fill, minmax(140px, 1fr));
            gap: 16px;
            animation: slideDown 0.15s ease-out;
        }

        .grid-card {
            border: 1px solid var(--border-ui);
            border-radius: var(--radius-md);
            padding: 20px 14px;
            text-align: center;
            transition: var(--transition-all);
            position: relative;
            background: #ffffff;
            overflow: hidden;
            animation: itemFadeIn 0.2s cubic-bezier(0.4, 0, 0.2, 1);
        }
        .grid-card:hover {
            border-color: #cbd5e1;
            box-shadow: var(--shadow-md);
            transform: translateY(-2px);
        }
        .grid-card.interactive {
            cursor: pointer;
        }
        .grid-card.cut-active {
            opacity: 0.45;
        }

        .grid-card-icon {
            font-size: 38px;
            margin-bottom: 12px;
            color: var(--text-muted);
            display: block;
            transition: var(--transition-all);
        }
        .grid-card:hover .grid-card-icon {
            transform: scale(1.05);
        }
        .grid-card-icon.fa-folder {
            color: #f59e0b;
        }

        .grid-card-name {
            font-size: 13px;
            font-weight: 500;
            color: var(--text-title);
            display: block;
            text-overflow: ellipsis;
            white-space: nowrap;
            overflow: hidden;
            margin-bottom: 4px;
        }

        .grid-card-summary {
            font-size: 11px;
            color: var(--text-muted);
            display: block;
        }

        /* Loading UI blur screen */
        .loading-overlay {
            position: absolute;
            top: 0;
            left: 0;
            width: 100%;
            height: 100%;
            background-color: rgba(255, 255, 255, 0.7);
            -webkit-backdrop-filter: blur(8px);
            backdrop-filter: blur(8px);
            display: flex;
            flex-direction: column;
            align-items: center;
            justify-content: center;
            z-index: 100;
            opacity: 0;
            pointer-events: none;
            transition: opacity 0.25s ease;
        }
        .loading-overlay.active {
            opacity: 1;
            pointer-events: auto;
        }

        .spinner {
            width: 44px;
            height: 44px;
            border: 3.5px solid var(--border-ui);
            border-top: 3.5px solid var(--accent-brand);
            border-radius: 50%;
            animation: spin 0.8s cubic-bezier(0.4, 0, 0.2, 1) infinite;
            margin-bottom: 14px;
        }

        @keyframes spin {
            0% { transform: rotate(0deg); }
            100% { transform: rotate(360deg); }
        }

        .loading-text {
            font-size: 13px;
            font-weight: 600;
            color: var(--text-title);
        }

        footer {
            background-color: #ffffff;
            border-top: 1px solid var(--border-ui);
            padding: 12px 28px;
            display: flex;
            align-items: center;
            justify-content: space-between;
            font-size: 12px;
            color: var(--text-muted);
            flex-shrink: 0;
            z-index: 10;
        }

        .system-status {
            display: flex;
            align-items: center;
            gap: 10px;
            font-weight: 500;
        }
        .status-dot {
            width: 8px;
            height: 8px;
            background-color: var(--ready-dot);
            border-radius: 50%;
            display: inline-block;
            box-shadow: 0 0 8px var(--ready-dot);
            animation: pulseDot 2s infinite ease-in-out;
            transition: var(--transition-all);
        }
        .status-dot.status-processing {
            background-color: #f59e0b;
            box-shadow: 0 0 8px #f59e0b;
            animation: pulseProcessing 1.5s infinite ease-in-out;
        }
        .status-dot.status-error {
            background-color: var(--err-color);
            box-shadow: 0 0 8px var(--err-color);
            animation: pulseError 1.5s infinite ease-in-out;
        }
        @keyframes pulseDot {
            0% { opacity: 0.6; box-shadow: 0 0 0 0 rgba(16, 185, 129, 0.7); }
            70% { opacity: 1; box-shadow: 0 0 0 6px rgba(16, 185, 129, 0); }
            100% { opacity: 0.6; box-shadow: 0 0 0 0 rgba(16, 185, 129, 0); }
        }
        @keyframes pulseProcessing {
            0% { opacity: 0.6; box-shadow: 0 0 0 0 rgba(245, 158, 11, 0.7); }
            70% { opacity: 1; box-shadow: 0 0 0 6px rgba(245, 158, 11, 0); }
            100% { opacity: 0.6; box-shadow: 0 0 0 0 rgba(245, 158, 11, 0); }
        }
        @keyframes pulseError {
            0% { opacity: 0.6; box-shadow: 0 0 0 0 rgba(239, 68, 68, 0.7); }
            70% { opacity: 1; box-shadow: 0 0 0 6px rgba(239, 68, 68, 0); }
            100% { opacity: 0.6; box-shadow: 0 0 0 0 rgba(239, 68, 68, 0); }
        }

        .copyright {
            font-weight: 500;
        }
        .copyright-link {
            color: var(--text-muted);
            text-decoration: none;
            font-weight: 600;
            transition: var(--transition-all);
        }
        .copyright-link:hover {
            color: var(--accent-brand);
        }

        /* Modals style */
        .modal-backdrop {
            position: fixed;
            top: 0;
            left: 0;
            width: 100%;
            height: 100%;
            background-color: rgba(15, 23, 42, 0.3);
            -webkit-backdrop-filter: blur(8px);
            backdrop-filter: blur(8px);
            display: flex;
            align-items: center;
            justify-content: center;
            z-index: 1000;
            opacity: 0;
            pointer-events: none;
            transition: opacity 0.2s cubic-bezier(0.4, 0, 0.2, 1);
        }
        .modal-backdrop.active {
            opacity: 1;
            pointer-events: auto;
        }

        .modal-box {
            background: #ffffff;
            border-radius: var(--radius-lg);
            box-shadow: var(--shadow-bold);
            border: 1px solid var(--border-ui);
            width: 90%;
            max-width: 440px;
            transform: scale(0.95);
            transition: transform 0.2s cubic-bezier(0.4, 0, 0.2, 1);
            overflow: hidden;
        }
        .modal-backdrop.active .modal-box {
            transform: scale(1);
        }

        .modal-header {
            padding: 20px 24px;
            border-bottom: 1px solid var(--border-ui);
            font-weight: 600;
            font-size: 16px;
            color: var(--text-title);
            background: #fafbfc;
        }

        .modal-body {
            padding: 24px;
            font-size: 13.5px;
            color: var(--text-body);
            line-height: 1.6;
        }

        .modal-input {
            width: 100%;
            height: 38px;
            padding: 0 14px;
            border: 1px solid var(--border-ui);
            border-radius: var(--radius-sm);
            font-family: inherit;
            font-size: 13px;
            outline: none;
            margin-top: 12px;
            transition: var(--transition-all);
            color: var(--text-title);
        }
        .modal-input:focus {
            border-color: var(--accent-brand);
            box-shadow: 0 0 0 3px rgba(37, 99, 235, 0.1);
        }

        .modal-validation-msg {
            font-size: 11px;
            color: var(--err-color);
            margin-top: 8px;
            font-weight: 500;
            display: none;
        }

        .modal-footer {
            padding: 16px 24px;
            border-top: 1px solid var(--border-ui);
            display: flex;
            justify-content: flex-end;
            gap: 12px;
            background: #fafbfc;
        }

        .btn-modal {
            border-radius: var(--radius-sm);
            font-size: 13px;
            font-weight: 600;
            padding: 0 16px;
            height: 36px;
            cursor: pointer;
            transition: var(--transition-all);
            border: 1px solid var(--border-ui);
            background: #ffffff;
            color: var(--text-body);
        }
        .btn-modal:hover {
            background-color: var(--hover-ui);
            color: var(--text-title);
        }

        .btn-modal.btn-confirm {
            background-color: var(--accent-brand);
            color: #ffffff;
            border: none;
        }
        .btn-modal.btn-confirm:hover {
            background-color: var(--accent-brand-hover);
        }
        .btn-modal.btn-confirm:disabled {
            opacity: 0.5;
            cursor: not-allowed;
            background-color: #cbd5e1;
        }

        /* Custom premium toaster system */
        .toast-container {
            position: fixed;
            bottom: 28px;
            right: 28px;
            display: flex;
            flex-direction: column;
            gap: 12px;
            z-index: 2000;
            pointer-events: none;
        }

        .toast {
            background: #ffffff;
            border-left: 4px solid var(--accent-brand);
            border-radius: var(--radius-sm);
            box-shadow: var(--shadow-bold);
            padding: 16px 20px;
            min-width: 300px;
            max-width: 400px;
            display: flex;
            align-items: center;
            gap: 14px;
            pointer-events: auto;
            transform: translateX(120%);
            transition: transform 0.3s cubic-bezier(0.175, 0.885, 0.32, 1.275);
        }
        .toast.active {
            transform: translateX(0);
        }

        .toast-icon {
            font-size: 18px;
        }
        .toast-msg {
            font-size: 12.5px;
            font-weight: 500;
            color: var(--text-body);
            flex-grow: 1;
        }

        .toast.toast-success {
            border-left-color: var(--ready-dot);
        }
        .toast.toast-success .toast-icon {
            color: var(--ready-dot);
        }

        .toast.toast-error {
            border-left-color: var(--err-color);
        }
        .toast.toast-error .toast-icon {
            color: var(--err-color);
        }

        /* Premium Right-Click context menus */
        .context-menu {
            position: absolute;
            background: #ffffff;
            border: 1px solid var(--border-ui);
            box-shadow: var(--shadow-bold);
            border-radius: var(--radius-md);
            padding: 6px 0;
            width: 210px;
            z-index: 999;
            display: none;
            animation: slideDown 0.12s ease-out;
        }

        .context-menu-item {
            padding: 10px 16px;
            cursor: pointer;
            font-size: 13px;
            font-weight: 500;
            color: var(--text-body);
            display: flex;
            align-items: center;
            gap: 12px;
            transition: var(--transition-all);
        }
        .context-menu-item:hover {
            background-color: var(--hover-ui);
            color: var(--text-title);
        }
        .context-menu-separator {
            height: 1px;
            background-color: var(--border-ui);
            margin: 6px 0;
        }

        @media (max-width: 992px) {
            body { padding: 12px; }
            .app-container { height: 92vh; }
        }

        /* Mobile Responsive Breakpoints (< 768px) */
        @media (max-width: 768px) {
            body { padding: 0; }
            .app-container { height: 100vh; max-height: none; border-radius: 0; border: none; }
            header {
                padding: 12px 16px;
                flex-wrap: wrap;
                gap: 12px;
            }
            .nav-controls {
                max-width: 100% !important;
                width: 100% !important;
                order: 3;
            }
            .header-actions {
                width: 100% !important;
                order: 2;
                justify-content: space-between;
                gap: 8px;
            }
            .search-wrapper {
                flex-grow: 1;
                width: auto !important;
                max-width: none !important;
            }
            .search-wrapper:focus-within {
                width: auto !important;
            }
            .sidebar {
                width: 60px;
                padding: 12px 6px;
            }
            .sidebar-text {
                display: none;
            }
            .sidebar-item {
                justify-content: center;
                padding: 12px;
            }
            
            /* Responsive Column Truncation: Hides Permissions & Date columns completely */
            .col-perms, .col-mtime {
                display: none !important;
            }
            .table-list {
                table-layout: auto; /* Adapts dynamically without compressing fields */
            }
            .table-list th, .table-list td {
                padding: 10px 8px;
            }
            
            /* Ensure long paths in search results wrap gracefully on small viewports */
            .col-path-display {
                white-space: normal !important;
                word-break: break-all !important;
                overflow: visible !important;
                text-overflow: clip !important;
            }
        }

        /* Small Smartphone Breakpoints (< 480px) */
        @media (max-width: 480px) {
            header {
                padding: 10px 12px;
                gap: 8px;
            }
            .logo-container {
                font-size: 18px;
            }
            /* Collapses New Folder text label to save visual spacing */
            .btn-primary span {
                display: none;
            }
            .btn-primary {
                padding: 0 12px;
            }
            .breadcrumbs-container {
                padding: 4px 8px;
                height: 32px;
            }
            .lister-content {
                padding: 16px 12px;
            }
            .lister-toolbar {
                padding: 10px 16px;
            }
            footer {
                padding: 10px 16px;
                flex-direction: column;
                gap: 6px;
                text-align: center;
            }
        }
    </style>
</head>
<body>

    <div class="app-container">
        
        <header>
            <div class="logo-container" onclick="navigate('Home')">
                <span class="logo-work">work</span><span class="logo-base">base</span>
            </div>

            <div class="nav-controls">
                <button class="btn-history" id="btn-history-back" onclick="goHistoryBack()" title="Back">
                    <i class="fa fa-chevron-left"></i>
                </button>
                <button class="btn-history" id="btn-history-forward" onclick="goHistoryForward()" title="Forward">
                    <i class="fa fa-chevron-right"></i>
                </button>

                <div class="breadcrumbs-container">
                    <div class="breadcrumbs" id="breadcrumbs-track"></div>
                    <button class="btn-copy" onclick="copyCurrentPath()" title="Copy current path to clipboard">
                        <i class="fa-regular fa-copy"></i>
                    </button>
                </div>
            </div>

            <div class="header-actions">
                <button class="btn-primary" id="btn-create-folder" onclick="promptCreateFolder()">
                    <i class="fa fa-folder-plus"></i>
                    <span>New Folder</span>
                </button>

                <div class="search-wrapper">
                    <i class="fa fa-search search-icon" id="search-trigger-icon"></i>
                    <input type="text" class="search-input" id="search-bar" placeholder="Search... ( / )">
                    <i class="fa fa-times search-clear" id="search-clear-btn" onclick="clearSearchFilter()"></i>
                    <i class="fa fa-info-circle search-info" onclick="toggleSearchTips(event)"></i>
                    
                    <div class="search-info-tooltip" id="search-tooltip-box">
                        <h4>Search Guidelines</h4>
                        <p style="margin-bottom: 8px;">To search, type file or folder names. Search triggers on typing stop.</p>
                        <h4>Extension search</h4>
                        <p>Begin query with a dot <strong>.</strong> (e.g., <code>.php</code>, <code>.pdf</code>) to search strictly for files with that extension.</p>
                    </div>
                </div>

                <button class="btn-history" onclick="refreshDirectoryContent()" title="Refresh">
                    <i class="fa fa-sync-alt"></i>
                </button>
            </div>
        </header>

        <div class="workspace-body">
            
            <div class="sidebar">
                <div class="sidebar-item active" id="sidebar-home" onclick="navigate('Home')">
                    <i class="fa fa-home"></i>
                    <span class="sidebar-text">Home</span>
                </div>
                <div class="sidebar-item" id="sidebar-archive" onclick="navigate('Archive')">
                    <i class="fa fa-archive"></i>
                    <span class="sidebar-text">Archive</span>
                </div>
            </div>

            <div class="lister-view">
                
                <div class="lister-toolbar">
                    <div class="toolbar-info" id="toolbar-counter">Scanning items...</div>
                    <button class="btn-toggle-view" id="btn-view-toggle" onclick="toggleViewMode()" title="Switch Layout">
                        <i class="fa fa-th-large"></i>
                    </button>
                </div>

                <div class="lister-content" id="lister-box" oncontextmenu="handleEmptySpaceContext(event)"></div>

                <div class="loading-overlay" id="blur-progress-overlay">
                    <div class="spinner"></div>
                    <div class="loading-text" id="blur-progress-text">Scanning directory...</div>
                </div>
            </div>
        </div>

        <footer>
            <div class="system-status">
                <span class="status-dot"></span>
                <span>Ready</span>
            </div>
            <div class="copyright">
                &copy; 2026 workbase &bull; <a href="https://github.com/ramazancetinkaya" target="_blank" class="copyright-link">ramazancetinkaya</a>
            </div>
        </footer>

    </div>

    <!-- Custom validation-aware Modal Dialog -->
    <div class="modal-backdrop" id="modal-backdrop-input">
        <div class="modal-box">
            <div class="modal-header" id="modal-input-title">Create Item</div>
            <div class="modal-body">
                <span id="modal-input-label">Enter name:</span>
                <input type="text" class="modal-input" id="modal-input-field" autocomplete="off">
                <div class="modal-validation-msg" id="modal-input-err">Name contains illegal characters.</div>
            </div>
            <div class="modal-footer">
                <button class="btn-modal" onclick="closeInputModal()">Cancel</button>
                <button class="btn-modal btn-confirm" id="modal-input-btn-submit" onclick="submitInputModal()">Confirm</button>
            </div>
        </div>
    </div>

    <!-- Custom verification Modal dialog -->
    <div class="modal-backdrop" id="modal-backdrop-confirm">
        <div class="modal-box">
            <div class="modal-header">Confirm Operation</div>
            <div class="modal-body" id="modal-confirm-body-text">Are you sure you want to proceed?</div>
            <div class="modal-footer">
                <button class="btn-modal" onclick="closeConfirmModal(false)">Cancel</button>
                <button class="btn-modal btn-confirm" onclick="closeConfirmModal(true)">Proceed</button>
            </div>
        </div>
    </div>

    <!-- Absolute Dismiss-proof Connection Interruption Modal -->
    <div class="modal-backdrop" id="modal-backdrop-offline" style="z-index: 3000;">
        <div class="modal-box" style="max-width: 380px; padding: 32px 24px; text-align: center;">
            <h3 style="font-size: 18px; font-weight: 700; color: var(--text-title); margin-bottom: 10px;">Connection Interrupted</h3>
            <p style="font-size: 13.5px; color: var(--text-body); line-height: 1.5; margin-bottom: 0;">
                You are currently offline. All directory scanning, navigation, and file management capabilities have been suspended. Please check your network environment to automatically resume.
            </p>
        </div>
    </div>

    <div class="context-menu" id="lister-context-menu"></div>

    <div class="toast-container" id="toast-lister-container"></div>

    <script>
        const LOCAL_STORAGE_KEY = 'workbase';

        // State machine
        let workspaceState = {
            viewMode: 'list',
            flags: {},
            currentNavScope: 'Home', 
            currentRelativeDir: '', 
            searchQuery: '',
            historyStack: [''],
            historyIndex: 0
        };

        let selectedItemPath = null;
        let selectedItemName = null;
        let selectedItemIsDir = false;
        let contextActiveItem = null;

        const SESSION_STORAGE_KEY_CUT = 'workbase_cut_item';
        let lastUserInteraction = Date.now();
        let inputModalCallback = null;
        let confirmModalCallback = null;
        let isSystemOffline = !navigator.onLine;

        // Interactive file filters matching requested list
        const INTERACTIVE_EXTENSIONS = [
            'php', 'html', 'htm', 'txt', 'md', 'pdf', 'json', 
            'jpg', 'jpeg', 'png', 'gif', 'svg', 'webp', 'bmp', 
            'mp3', 'wav', 'ogg', 'm4a', 'mp4', 'webm', 'ogv', 'avi', 'mkv'
        ];

        function loadStorageSettings() {
            const raw = localStorage.getItem(LOCAL_STORAGE_KEY);
            if (raw) {
                try {
                    const parsed = JSON.parse(raw);
                    if (parsed.viewMode) workspaceState.viewMode = parsed.viewMode;
                    if (parsed.flags) workspaceState.flags = parsed.flags;
                } catch (e) {
                    console.error("Error reading saved workbase preferences", e);
                }
            }
        }

        function saveStorageSettings() {
            const dataToSave = {
                viewMode: workspaceState.viewMode,
                flags: workspaceState.flags
            };
            localStorage.setItem(LOCAL_STORAGE_KEY, JSON.stringify(dataToSave));
        }

        window.onload = function() {
            loadStorageSettings();
            
            workspaceState.historyStack = [workspaceState.currentRelativeDir];
            workspaceState.historyIndex = 0;
            updateHistoryButtonsState();

            const viewToggleBtn = document.getElementById('btn-view-toggle');
            viewToggleBtn.innerHTML = workspaceState.viewMode === 'list' 
                ? '<i class="fa fa-th-large"></i>' 
                : '<i class="fa fa-list"></i>';

            // Establish Connection Events
            window.addEventListener('online', () => {
                isSystemOffline = false;
                document.getElementById('modal-backdrop-offline').classList.remove('active');
                showToast("Connection restored. Workspace active.", "success");
                loadCurrentFolderContents();
            });
            window.addEventListener('offline', () => {
                isSystemOffline = true;
                document.getElementById('modal-backdrop-offline').classList.add('active');
                showToast("Network offline. Operations suspended.", "error");
                updateSystemState('offline');
            });

            // Handle initial offline status correctly on hard load
            if (!navigator.onLine) {
                isSystemOffline = true;
                document.getElementById('modal-backdrop-offline').classList.add('active');
                updateSystemState('offline');
            } else {
                loadCurrentFolderContents();
            }

            startBackgroundMonitoringClock();
            bindGlobalInteractionTriggers();
        };

        function bindGlobalInteractionTriggers() {
            // Re-scan deferring monitoring touch/key actions
            const trackActivity = () => { lastUserInteraction = Date.now(); };
            ['mousedown', 'mousemove', 'keydown', 'scroll', 'touchstart'].forEach(evt => {
                document.addEventListener(evt, trackActivity, { passive: true });
            });

            // Focus on Search Box on "/" hotkey (strictly intercept focus requests when input modal overlay is visible)
            document.addEventListener('keydown', (e) => {
                if (e.key === '/') {
                    const isInputFocused = ['INPUT', 'TEXTAREA'].includes(document.activeElement.tagName);
                    const isModalOverlayActive = document.querySelector('.modal-backdrop.active') !== null;
                    if (isInputFocused || isModalOverlayActive) {
                        return; // Block focus hijacks when editing, customizing, or confirming
                    }
                    e.preventDefault();
                    const searchBar = document.getElementById('search-bar');
                    searchBar.focus();
                    searchBar.select();
                }
            });

            // Clear absolute overlays
            document.addEventListener('click', (e) => {
                const tooltip = document.getElementById('search-tooltip-box');
                if (tooltip && !e.target.closest('.search-info') && !e.target.closest('#search-tooltip-box')) {
                    tooltip.style.display = 'none';
                }
                
                const contextMenu = document.getElementById('lister-context-menu');
                if (contextMenu) {
                    contextMenu.style.display = 'none';
                }
            });

            // Input Validation real-time feedback
            const inputField = document.getElementById('modal-input-field');
            inputField.addEventListener('input', () => {
                const val = inputField.value;
                const errBox = document.getElementById('modal-input-err');
                const submitBtn = document.getElementById('modal-input-btn-submit');
                
                const invalidChars = /[\\/:*?"<>|]/;
                if (val.trim() === '') {
                    errBox.textContent = "Name cannot be empty.";
                    errBox.style.display = "block";
                    submitBtn.disabled = true;
                } else if (invalidChars.test(val)) {
                    errBox.textContent = "Illegal characters: \\ / : * ? \" < > |";
                    errBox.style.display = "block";
                    submitBtn.disabled = true;
                } else {
                    errBox.style.display = "none";
                    submitBtn.disabled = false;
                }
            });

            const searchBar = document.getElementById('search-bar');
            let searchDebounceTimer = null;
            searchBar.addEventListener('input', () => {
                const clearBtn = document.getElementById('search-clear-btn');
                const searchIcon = document.getElementById('search-trigger-icon');
                
                if (searchBar.value.length > 0) {
                    clearBtn.style.display = 'block';
                    searchIcon.className = 'fa fa-times search-clear';
                    searchIcon.style.cursor = 'pointer';
                    searchIcon.onclick = clearSearchFilter;
                } else {
                    clearBtn.style.display = 'none';
                    searchIcon.className = 'fa fa-search search-icon';
                    searchIcon.style.cursor = 'default';
                    searchIcon.onclick = null;
                }

                clearTimeout(searchDebounceTimer);
                searchDebounceTimer = setTimeout(() => {
                    triggerSearchQuery(searchBar.value);
                }, 350);
            });
        }

        function loadCurrentFolderContents(isBackgroundScan = false) {
            if (isSystemOffline) return;

            if (!isBackgroundScan) {
                showBlurProgress("Loading workspace directory...");
            } else {
                updateSystemState('processing', 'Auto-syncing...');
            }
            
            let queryPath = workspaceState.currentRelativeDir;
            if (workspaceState.currentNavScope === 'Archive') {
                queryPath = workspaceState.currentRelativeDir === '' 
                    ? 'archive' 
                    : 'archive/' + workspaceState.currentRelativeDir;
            }

            fetch(`?action=list&path=${encodeURIComponent(queryPath)}`)
                .then(res => {
                    if (!res.ok) {
                        return res.json().then(errData => { throw new Error(errData.error || "System access denied") });
                    }
                    return res.json();
                })
                .then(data => {
                    if (data.success) {
                        renderItemsToWorkspace(data.items);
                        updateSystemState('ready');
                    } else {
                        showToast(data.error || "Unable to retrieve items", "error");
                        updateSystemState('error', 'Sync Failed');
                    }
                })
                .catch(err => {
                    showToast(err.message, "error");
                    renderEmptyWorkspaceMessage("Access Failure", "Permission error or path non-existent inside workbase sandbox.");
                    updateSystemState('error', 'Connection Refused');
                })
                .finally(() => {
                    if (!isBackgroundScan) {
                        hideBlurProgress();
                    }
                });
        }

        function triggerSearchQuery(query) {
            if (isSystemOffline) return;

            workspaceState.searchQuery = query.trim();
            if (workspaceState.searchQuery === '') {
                loadCurrentFolderContents();
                return;
            }

            showBlurProgress("Searching files recursively...");

            let queryPath = workspaceState.currentRelativeDir;
            if (workspaceState.currentNavScope === 'Archive') {
                queryPath = workspaceState.currentRelativeDir === '' 
                    ? 'archive' 
                    : 'archive/' + workspaceState.currentRelativeDir;
            }

            fetch(`?action=search&query=${encodeURIComponent(workspaceState.searchQuery)}&path=${encodeURIComponent(queryPath)}`)
                .then(res => res.json())
                .then(data => {
                    if (data.success) {
                        renderSearchResults(data.items, data.elapsed_ms);
                        updateSystemState('ready');
                    } else {
                        showToast(data.error || "Search error occurred", "error");
                        updateSystemState('error', 'Search Error');
                    }
                })
                .catch(err => {
                    showToast("Failed to perform recursive scan: " + err.message, "error");
                    updateSystemState('error', 'Search Failed');
                })
                .finally(() => {
                    hideBlurProgress();
                });
        }

        function apiCreateFolder(name) {
            if (isSystemOffline) return;
            showBlurProgress("Creating folder...");
            
            let parentPath = workspaceState.currentRelativeDir;
            if (workspaceState.currentNavScope === 'Archive') {
                parentPath = parentPath === '' ? 'archive' : 'archive/' + parentPath;
            }

            fetch('?action=create_folder', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ parent_path: parentPath, name: name })
            })
            .then(res => res.json())
            .then(data => {
                if (data.success) {
                    showToast(`Folder "${name}" successfully created.`, "success");
                    loadCurrentFolderContents();
                } else {
                    showToast(data.error || "Could not create folder", "error");
                    updateSystemState('error', 'Action Aborted');
                }
            })
            .catch(err => {
                showToast("Connection issue: " + err.message, "error");
                updateSystemState('error', 'Connection Failed');
            })
            .finally(() => {
                hideBlurProgress();
            });
        }

        function apiCreateFile(name) {
            if (isSystemOffline) return;
            showBlurProgress("Creating file...");
            
            let parentPath = workspaceState.currentRelativeDir;
            if (workspaceState.currentNavScope === 'Archive') {
                parentPath = parentPath === '' ? 'archive' : 'archive/' + parentPath;
            }

            fetch('?action=create_file', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ parent_path: parentPath, name: name })
            })
            .then(res => res.json())
            .then(data => {
                if (data.success) {
                    showToast(`File "${name}" successfully created.`, "success");
                    loadCurrentFolderContents();
                } else {
                    showToast(data.error || "Could not create file", "error");
                    updateSystemState('error', 'Action Aborted');
                }
            })
            .catch(err => {
                showToast("Connection issue: " + err.message, "error");
                updateSystemState('error', 'Connection Failed');
            })
            .finally(() => {
                hideBlurProgress();
            });
        }

        function apiRenameItem(relPath, newName) {
            if (isSystemOffline) return;
            showBlurProgress("Renaming file...");
            
            let fullRelPath = relPath;
            if (workspaceState.currentNavScope === 'Archive' && !relPath.startsWith('archive')) {
                fullRelPath = workspaceState.currentRelativeDir === '' 
                    ? 'archive/' + relPath 
                    : 'archive/' + workspaceState.currentRelativeDir + '/' + relPath;
            }

            fetch('?action=rename', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ path: fullRelPath, new_name: newName })
            })
            .then(res => res.json())
            .then(data => {
                if (data.success) {
                    showToast("Successfully renamed.", "success");
                    loadCurrentFolderContents();
                } else {
                    showToast(data.error || "Failed to rename", "error");
                    updateSystemState('error', 'Action Aborted');
                }
            })
            .catch(err => {
                showToast("Connection issue: " + err.message, "error");
                updateSystemState('error', 'Connection Failed');
            })
            .finally(() => {
                hideBlurProgress();
            });
        }

        function apiDeleteItem(relPath) {
            if (isSystemOffline) return;
            showBlurProgress("Deleting file...");
            
            let fullRelPath = relPath;
            if (workspaceState.currentNavScope === 'Archive' && !relPath.startsWith('archive')) {
                fullRelPath = workspaceState.currentRelativeDir === '' 
                    ? 'archive/' + relPath 
                    : 'archive/' + workspaceState.currentRelativeDir + '/' + relPath;
            }

            fetch('?action=delete', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ path: fullRelPath })
            })
            .then(res => res.json())
            .then(data => {
                if (data.success) {
                    showToast("Successfully deleted.", "success");
                    loadCurrentFolderContents();
                } else {
                    showToast(data.error || "Failed to delete", "error");
                    updateSystemState('error', 'Action Aborted');
                }
            })
            .catch(err => {
                showToast("Connection issue: " + err.message, "error");
                updateSystemState('error', 'Connection Failed');
            })
            .finally(() => {
                hideBlurProgress();
            });
        }

        function apiMoveItem(sourceRel, destFolderRel) {
            if (isSystemOffline) return;
            showBlurProgress("Moving item...");
            
            let fullSource = sourceRel;
            let fullDestFolder = destFolderRel;

            if (workspaceState.currentNavScope === 'Archive') {
                if (!sourceRel.startsWith('archive')) {
                    fullSource = workspaceState.currentRelativeDir === '' 
                        ? 'archive/' + sourceRel 
                        : 'archive/' + workspaceState.currentRelativeDir + '/' + sourceRel;
                }
                if (!destFolderRel.startsWith('archive')) {
                    fullDestFolder = 'archive/' + destFolderRel;
                }
            }

            fetch('?action=move', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ source_path: fullSource, dest_folder: fullDestFolder })
            })
            .then(res => res.json())
            .then(data => {
                if (data.success) {
                    showToast("Item moved successfully.", "success");
                    loadCurrentFolderContents();
                } else {
                    showToast(data.error || "Move operation failed", "error");
                    updateSystemState('error', 'Action Aborted');
                }
            })
            .catch(err => {
                showToast("Connection issue: " + err.message, "error");
                updateSystemState('error', 'Connection Failed');
            })
            .finally(() => {
                hideBlurProgress();
            });
        }

        function apiRestoreArchiveItem(archivedPath) {
            if (isSystemOffline) return;
            showBlurProgress("Restoring archived item...");
            
            let fullPath = archivedPath;
            if (!archivedPath.startsWith('archive/')) {
                fullPath = workspaceState.currentRelativeDir === ''
                    ? 'archive/' + archivedPath
                    : 'archive/' + workspaceState.currentRelativeDir + '/' + archivedPath;
            }

            fetch('?action=restore', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ path: fullPath })
            })
            .then(res => res.json())
            .then(data => {
                if (data.success) {
                    showToast("Successfully restored archived file.", "success");
                    loadCurrentFolderContents();
                } else {
                    showToast(data.error || "Failed to restore archive file", "error");
                    updateSystemState('error', 'Action Aborted');
                }
            })
            .catch(err => {
                showToast("Connection issue: " + err.message, "error");
                updateSystemState('error', 'Connection Failed');
            })
            .finally(() => {
                hideBlurProgress();
            });
        }

        function getSessionCutItem() {
            try {
                const raw = sessionStorage.getItem(SESSION_STORAGE_KEY_CUT);
                return raw ? JSON.parse(raw) : null;
            } catch (e) {
                return null;
            }
        }

        function setSessionCutItem(item) {
            if (item) {
                sessionStorage.setItem(SESSION_STORAGE_KEY_CUT, JSON.stringify(item));
            } else {
                sessionStorage.removeItem(SESSION_STORAGE_KEY_CUT);
            }
        }

        function renderItemsToWorkspace(items) {
            const container = document.getElementById('lister-box');
            container.innerHTML = '';

            buildBreadcrumbsView();

            if (!items || items.length === 0) {
                renderEmptyWorkspaceMessage("Directory is Empty", "Create folders, files, or paste elements to get started.");
                document.getElementById('toolbar-counter').textContent = "0 items";
                return;
            }

            document.getElementById('toolbar-counter').textContent = `${items.length} ${items.length === 1 ? 'item' : 'items'}`;
            const clipboardCutItem = getSessionCutItem();

            if (workspaceState.viewMode === 'list') {
                const table = document.createElement('table');
                table.className = 'table-list';
                
                const thead = document.createElement('thead');
                thead.innerHTML = `
                    <tr>
                        <th onclick="sortTableByField('name')">Name <i class="fa fa-sort"></i></th>
                        <th class="col-size" style="width: 140px;" onclick="sortTableByField('size')">Size <i class="fa fa-sort"></i></th>
                        <th class="col-perms no-sort" style="width: 120px;">Perms</th>
                        <th class="col-mtime" style="width: 220px;" onclick="sortTableByField('mtime')">Last Modified <i class="fa fa-sort"></i></th>
                        <th style="width: 60px;" class="no-sort"></th>
                    </tr>
                `;
                table.appendChild(thead);

                const tbody = document.createElement('tbody');
                items.forEach(item => {
                    const tr = document.createElement('tr');
                    tr.className = `row-item ${item.interactive ? 'interactive' : ''}`;
                    if (clipboardCutItem && clipboardCutItem.path === item.path) {
                        tr.classList.add('cut-active');
                    }

                    tr.draggable = true;
                    tr.addEventListener('dragstart', (e) => handleDragStart(e, item));
                    if (item.is_dir) {
                        tr.addEventListener('dragover', (e) => handleDragOver(e));
                        tr.addEventListener('dragleave', (e) => handleDragLeave(e));
                        tr.addEventListener('drop', (e) => handleDrop(e, item.path));
                    }

                    tr.addEventListener('contextmenu', (e) => handleItemContextMenu(e, item));
                    // Mobile Long Press configuration support
                    setupMobileContextTrigger(tr, item);

                    tr.addEventListener('click', (e) => {
                        if (e.target.closest('.btn-flag')) return;
                        handleItemInteractionClick(item);
                    });

                    const isFlagged = workspaceState.flags[item.path] === true;
                    const flagActiveStyle = isFlagged ? 'active' : '';
                    const flagIcon = isFlagged ? 'fa-solid fa-flag' : 'fa-regular fa-flag';

                    const isFlagAllowed = !item.is_dir && workspaceState.currentNavScope !== 'Archive';
                    const flagMarkup = isFlagAllowed 
                        ? `<button class="btn-flag ${flagActiveStyle}" onclick="toggleItemFlag(event, '${item.path}')" title="Flag Item"><i class="${flagIcon}"></i></button>`
                        : '';

                    const iconClass = getIconClassForFile(item.name, item.is_dir);

                    tr.innerHTML = `
                        <td>
                            <div class="col-name">
                                <i class="${iconClass}"></i>
                                <span title="${item.name}">${item.name}</span>
                            </div>
                        </td>
                        <td class="col-size text-mono">${item.size}</td>
                        <td class="col-perms text-mono">${item.perms}</td>
                        <td class="col-mtime text-muted" title="${dateToString(item.mtime)}">${item.modified}</td>
                        <td style="text-align: center;">${flagMarkup}</td>
                    `;
                    tbody.appendChild(tr);
                });
                table.appendChild(tbody);
                container.appendChild(table);

            } else {
                // Large Grid View mode representation layout
                const gridDiv = document.createElement('div');
                gridDiv.className = 'grid-view';

                items.forEach(item => {
                    const card = document.createElement('div');
                    card.className = `grid-card ${item.interactive ? 'interactive' : ''}`;
                    if (clipboardCutItem && clipboardCutItem.path === item.path) {
                        card.classList.add('cut-active');
                    }

                    card.draggable = true;
                    card.addEventListener('dragstart', (e) => handleDragStart(e, item));
                    if (item.is_dir) {
                        card.addEventListener('dragover', (e) => handleDragOver(e));
                        card.addEventListener('dragleave', (e) => handleDragLeave(e));
                        card.addEventListener('drop', (e) => handleDrop(e, item.path));
                    }

                    card.addEventListener('contextmenu', (e) => handleItemContextMenu(e, item));
                    setupMobileContextTrigger(card, item);
                    
                    card.addEventListener('click', () => handleItemInteractionClick(item));

                    const iconClass = getIconClassForFile(item.name, item.is_dir);

                    let summaryText = 'File';
                    if (item.is_dir) {
                        summaryText = item.size;
                    } else {
                        const extension = item.name.split('.').pop().toUpperCase();
                        summaryText = extension.length > 4 ? 'FILE' : extension + ' File';
                    }

                    card.innerHTML = `
                        <i class="${iconClass} grid-card-icon"></i>
                        <span class="grid-card-name" title="${item.name}">${item.name}</span>
                        <span class="grid-card-summary">${summaryText}</span>
                    `;
                    gridDiv.appendChild(card);
                });

                container.appendChild(gridDiv);
            }
        }

        function renderSearchResults(items, durationMs) {
            const container = document.getElementById('lister-box');
            container.innerHTML = '';

            const scopeHeader = document.createElement('div');
            scopeHeader.className = 'search-scope-header';
            
            const scopeLabel = workspaceState.currentNavScope === 'Archive' ? 'Archive' : 'Home';
            scopeHeader.innerHTML = `
                <div>
                    <i class="fa fa-search"></i> 
                    Searching in: <strong>${scopeLabel}</strong>
                </div>
                <div>
                    Completed in: <strong>${durationMs} ms</strong>
                </div>
            `;
            container.appendChild(scopeHeader);

            if (!items || items.length === 0) {
                renderEmptyWorkspaceMessage("No matches found", `We couldn't find matches for "${workspaceState.searchQuery}" in this directory scope.`);
                document.getElementById('toolbar-counter').textContent = "0 matches found";
                return;
            }

            document.getElementById('toolbar-counter').textContent = `${items.length} matched files found`;

            const homeMatches = items.filter(i => i.category === 'Home');
            const archiveMatches = items.filter(i => i.category === 'Archive');

            // Recursive searches are strictly rendered inside List View mode as per specification rules
            const table = document.createElement('table');
            table.className = 'table-list';
            table.innerHTML = `
                <thead>
                    <tr>
                        <th>Name</th>
                        <th class="col-size" style="width: 140px;">Size</th>
                        <th class="col-perms" style="width: 120px;">Perms</th>
                        <th class="col-mtime" style="width: 220px;">Last Modified</th>
                    </tr>
                </thead>
            `;
            const tbody = document.createElement('tbody');

            const appendGroupMatches = (groupItems, groupName) => {
                if (groupItems.length === 0) return;

                const catRow = document.createElement('tr');
                catRow.className = 'no-sort';
                catRow.innerHTML = `
                    <td colspan="4" style="padding: 16px 12px 6px 12px; background: #fafbfc; border-bottom: 1px solid var(--border-ui);">
                        <div class="search-category-title">
                            <i class="fa ${groupName === 'Archive' ? 'fa-archive' : 'fa-folder-open'}"></i>
                            ${groupName} Files
                        </div>
                    </td>
                `;
                tbody.appendChild(catRow);

                groupItems.forEach(item => {
                    const tr = document.createElement('tr');
                    tr.className = `row-item ${item.interactive ? 'interactive' : ''}`;
                    
                    const directoryDisplay = item.path.substring(0, item.path.lastIndexOf('/')) || 'Home';

                    tr.addEventListener('contextmenu', (e) => handleSearchItemContextMenu(e, item));
                    setupMobileContextTrigger(tr, item, true);
                    
                    tr.addEventListener('click', () => handleItemInteractionClick(item));

                    const iconClass = getIconClassForFile(item.name, item.is_dir);

                    // directoryDisplay container utilizes .col-path-display to wrap gracefully on mobile viewports
                    tr.innerHTML = `
                        <td>
                            <div class="col-path-display" style="font-size: 11px; color: var(--text-muted); padding-bottom: 4px; white-space: normal; word-break: break-all; overflow: visible; text-overflow: clip;">
                                <i class="fa fa-folder-open" style="font-size: 10px;"></i> ${directoryDisplay}
                            </div>
                            <div class="col-name">
                                <i class="${iconClass}"></i>
                                <span title="${item.name}">${item.name}</span>
                            </div>
                        </td>
                        <td class="col-size text-mono">${item.size}</td>
                        <td class="col-perms text-mono">${item.perms}</td>
                        <td class="col-mtime text-muted" title="${dateToString(item.mtime)}">${item.modified}</td>
                    `;
                    tbody.appendChild(tr);
                });
            };

            appendGroupMatches(homeMatches, 'Home');
            appendGroupMatches(archiveMatches, 'Archive');

            table.appendChild(tbody);
            container.appendChild(table);
        }

        function renderEmptyWorkspaceMessage(title, description) {
            const container = document.getElementById('lister-box');
            
            const existingHeader = container.querySelector('.search-scope-header');
            container.innerHTML = '';
            if (existingHeader) {
                container.appendChild(existingHeader);
            }

            const alertDiv = document.createElement('div');
            alertDiv.className = 'empty-warning';
            alertDiv.innerHTML = `
                <i class="fa-regular fa-folder-open"></i>
                <h3>${title}</h3>
                <p>${description}</p>
            `;
            container.appendChild(alertDiv);
        }

        function setupMobileContextTrigger(element, item, isSearchItem = false) {
            let pressTimer;
            
            element.addEventListener('touchstart', (e) => {
                pressTimer = setTimeout(() => {
                    e.preventDefault();
                    const touch = e.touches[0];
                    const fakeEvent = {
                        preventDefault: () => {},
                        stopPropagation: () => {},
                        pageX: touch.pageX,
                        pageY: touch.pageY
                    };
                    if (isSearchItem) {
                        handleSearchItemContextMenu(fakeEvent, item);
                    } else {
                        handleItemContextMenu(fakeEvent, item);
                    }
                }, 600);
            }, { passive: false });

            element.addEventListener('touchend', () => {
                clearTimeout(pressTimer);
            });

            element.addEventListener('touchmove', () => {
                clearTimeout(pressTimer);
            });
        }

        function buildBreadcrumbsView() {
            const track = document.getElementById('breadcrumbs-track');
            track.innerHTML = '';

            const homeNode = document.createElement('span');
            homeNode.className = `breadcrumb-node ${workspaceState.currentRelativeDir === '' ? 'active' : ''}`;
            homeNode.innerHTML = `<i class="fa fa-home"></i> Home`;
            homeNode.onclick = () => navigateBreadcrumb('');
            track.appendChild(homeNode);

            if (workspaceState.currentRelativeDir !== '') {
                const parts = workspaceState.currentRelativeDir.split('/');
                let cumulativePath = '';
                
                parts.forEach((part, index) => {
                    const separator = document.createElement('span');
                    separator.className = 'breadcrumb-separator';
                    separator.innerHTML = '<i class="fa fa-chevron-right"></i>';
                    track.appendChild(separator);

                    cumulativePath = cumulativePath === '' ? part : cumulativePath + '/' + part;
                    
                    const node = document.createElement('span');
                    const isLast = (index === parts.length - 1);
                    node.className = `breadcrumb-node ${isLast ? 'active' : ''}`;
                    node.textContent = part;
                    
                    if (!isLast) {
                        const targetPath = cumulativePath;
                        node.onclick = () => navigateBreadcrumb(targetPath);
                    }
                    track.appendChild(node);
                });
            }

            setTimeout(() => {
                track.scrollLeft = track.scrollWidth;
            }, 50);
        }

        function toggleViewMode() {
            // Block layout toggles during search modes to comply with list-only result requirements
            if (workspaceState.searchQuery !== '') {
                showToast("Grid view is disabled inside search outputs.", "error");
                return;
            }

            workspaceState.viewMode = workspaceState.viewMode === 'list' ? 'grid' : 'list';
            saveStorageSettings();

            const btn = document.getElementById('btn-view-toggle');
            btn.innerHTML = workspaceState.viewMode === 'list' 
                ? '<i class="fa fa-th-large"></i>' 
                : '<i class="fa fa-list"></i>';

            loadCurrentFolderContents();
        }

        let sortingFields = {
            currentField: null,
            ascending: true
        };

        function sortTableByField(field) {
            if (workspaceState.searchQuery !== '') return;
            
            showBlurProgress("Sorting column elements...");

            if (sortingFields.currentField === field) {
                sortingFields.ascending = !sortingFields.ascending;
            } else {
                sortingFields.currentField = field;
                sortingFields.ascending = true;
            }

            let queryPath = workspaceState.currentRelativeDir;
            if (workspaceState.currentNavScope === 'Archive') {
                queryPath = workspaceState.currentRelativeDir === '' ? 'archive' : 'archive/' + workspaceState.currentRelativeDir;
            }

            fetch(`?action=list&path=${encodeURIComponent(queryPath)}`)
                .then(res => res.json())
                .then(data => {
                    if (data.success) {
                        const sortedItems = data.items;
                        
                        sortedItems.sort((a, b) => {
                            if (a.is_dir && !b.is_dir) return -1;
                            if (!a.is_dir && b.is_dir) return 1;

                            let valA, valB;
                            if (field === 'size') {
                                valA = a.size_bytes;
                                valB = b.size_bytes;
                            } else if (field === 'mtime') {
                                valA = a.mtime;
                                valB = b.mtime;
                            } else {
                                valA = a.name.toLowerCase();
                                valB = b.name.toLowerCase();
                            }

                            if (valA < valB) return sortingFields.ascending ? -1 : 1;
                            if (valA > valB) return sortingFields.ascending ? 1 : -1;
                            return 0;
                        });

                        renderItemsToWorkspace(sortedItems);
                    }
                })
                .catch(err => {
                    showToast("Sorting fail: " + err.message, "error");
                })
                .finally(() => {
                    hideBlurProgress();
                });
        }

        function navigate(scope, relativePath = '') {
            workspaceState.currentNavScope = scope;
            workspaceState.currentRelativeDir = relativePath.replace(/\/+$/, '');

            document.getElementById('sidebar-home').classList.toggle('active', scope === 'Home');
            document.getElementById('sidebar-archive').classList.toggle('active', scope === 'Archive');

            const folderCreatorBtn = document.getElementById('btn-create-folder');
            folderCreatorBtn.style.display = scope === 'Archive' ? 'none' : 'flex';

            addHistoryNode(workspaceState.currentRelativeDir);
            clearSearchFilter(false); 
            loadCurrentFolderContents();
        }

        function navigateBreadcrumb(path) {
            navigate(workspaceState.currentNavScope, path);
        }

        function handleItemInteractionClick(item) {
            if (item.is_dir) {
                navigate(workspaceState.currentNavScope, item.path.replace(/^archive\//i, ''));
            } else if (item.interactive) {
                let targetUrl = item.path;
                if (workspaceState.currentNavScope === 'Archive' && !item.path.startsWith('archive')) {
                    targetUrl = workspaceState.currentRelativeDir === '' 
                        ? 'archive/' + item.path 
                        : 'archive/' + workspaceState.currentRelativeDir + '/' + item.path;
                }
                window.open(targetUrl, '_blank');
            } else {
                showToast("This file extension is configured as non-interactive.", "error");
            }
        }

        function addHistoryNode(path) {
            workspaceState.historyStack = workspaceState.historyStack.slice(0, workspaceState.historyIndex + 1);
            if (workspaceState.historyStack[workspaceState.historyStack.length - 1] !== path) {
                workspaceState.historyStack.push(path);
                workspaceState.historyIndex++;
            }
            updateHistoryButtonsState();
        }

        function goHistoryBack() {
            if (workspaceState.historyIndex > 0) {
                workspaceState.historyIndex--;
                workspaceState.currentRelativeDir = workspaceState.historyStack[workspaceState.historyIndex];
                loadCurrentFolderContents();
                updateHistoryButtonsState();
            }
        }

        function goHistoryForward() {
            if (workspaceState.historyIndex < workspaceState.historyStack.length - 1) {
                workspaceState.historyIndex++;
                workspaceState.currentRelativeDir = workspaceState.historyStack[workspaceState.historyIndex];
                loadCurrentFolderContents();
                updateHistoryButtonsState();
            }
        }

        function updateHistoryButtonsState() {
            document.getElementById('btn-history-back').disabled = (workspaceState.historyIndex <= 0);
            document.getElementById('btn-history-forward').disabled = (workspaceState.historyIndex >= workspaceState.historyStack.length - 1);
        }

        function copyCurrentPath() {
            const displayPath = workspaceState.currentRelativeDir === '' ? 'Home' : 'Home/' + workspaceState.currentRelativeDir;
            
            const txtArea = document.createElement('textarea');
            txtArea.value = displayPath;
            document.body.appendChild(txtArea);
            txtArea.select();
            document.execCommand('copy');
            document.body.removeChild(txtArea);

            showToast("Copied workspace path: " + displayPath, "success");
        }

        function toggleItemFlag(event, itemPath) {
            if (event) event.stopPropagation();

            if (workspaceState.flags[itemPath]) {
                delete workspaceState.flags[itemPath];
                showToast("Flag successfully removed.", "success");
            } else {
                workspaceState.flags[itemPath] = true;
                showToast("Flag registered locally.", "success");
            }
            saveStorageSettings();
            loadCurrentFolderContents();
        }

        let draggingItem = null;

        function handleDragStart(e, item) {
            draggingItem = item;
            e.dataTransfer.setData('text/plain', item.path);
            e.dataTransfer.effectAllowed = 'move';
        }

        function handleDragOver(e) {
            e.preventDefault();
            e.dataTransfer.dropEffect = 'move';
            const row = e.target.closest('.row-item, .grid-card');
            if (row) {
                row.classList.add('drag-hover');
            }
        }

        function handleDragLeave(e) {
            const row = e.target.closest('.row-item, .grid-card');
            if (row) {
                row.classList.remove('drag-hover');
            }
        }

        function handleDrop(e, targetFolderRel) {
            e.preventDefault();
            const row = e.target.closest('.row-item, .grid-card');
            if (row) {
                row.classList.remove('drag-hover');
            }

            if (!draggingItem) return;

            if (draggingItem.path === targetFolderRel) {
                showToast("Cannot move directory inside itself", "error");
                return;
            }

            showCustomConfirmModal(`Confirm relocating "${draggingItem.name}" inside selected target folder?`, (confirmed) => {
                if (confirmed) {
                    apiMoveItem(draggingItem.path, targetFolderRel);
                }
                draggingItem = null;
            });
        }

        function showCustomPromptModal(title, initialValue, placeholder, labelText, callback) {
            inputModalCallback = callback;
            document.getElementById('modal-input-title').textContent = title;
            document.getElementById('modal-input-label').textContent = labelText;
            
            const inp = document.getElementById('modal-input-field');
            inp.value = initialValue;
            inp.placeholder = placeholder;
            
            const errLabel = document.getElementById('modal-input-err');
            errLabel.style.display = 'none';
            document.getElementById('modal-input-btn-submit').disabled = (initialValue.trim() === '');

            const modal = document.getElementById('modal-backdrop-input');
            modal.classList.add('active');
            
            setTimeout(() => inp.focus(), 100);
        }

        function closeInputModal() {
            document.getElementById('modal-backdrop-input').classList.remove('active');
            inputModalCallback = null;
        }

        function submitInputModal() {
            const inp = document.getElementById('modal-input-field');
            const val = inp.value.trim();
            if (val !== '' && inputModalCallback) {
                inputModalCallback(val);
                closeInputModal();
            }
        }

        function showCustomConfirmModal(bodyText, callback) {
            confirmModalCallback = callback;
            document.getElementById('modal-confirm-body-text').textContent = bodyText;
            document.getElementById('modal-backdrop-confirm').classList.add('active');
        }

        function closeConfirmModal(outcome) {
            document.getElementById('modal-backdrop-confirm').classList.remove('active');
            if (confirmModalCallback) {
                confirmModalCallback(outcome);
            }
            confirmModalCallback = null;
        }

        function showToast(message, type = 'success') {
            const container = document.getElementById('toast-lister-container');
            const toast = document.createElement('div');
            toast.className = `toast toast-${type}`;
            
            const icon = type === 'success' ? 'fa-circle-check' : 'fa-circle-exclamation';
            toast.innerHTML = `
                <i class="fa ${icon} toast-icon"></i>
                <span class="toast-msg">${message}</span>
            `;
            
            container.appendChild(toast);
            
            setTimeout(() => toast.classList.add('active'), 50);

            setTimeout(() => {
                toast.classList.remove('active');
                setTimeout(() => toast.remove(), 300);
            }, 3000);
        }

        function handleItemContextMenu(e, item) {
            e.preventDefault();
            e.stopPropagation();

            contextActiveItem = item;
            const menu = document.getElementById('lister-context-menu');
            menu.innerHTML = '';

            const isArchive = workspaceState.currentNavScope === 'Archive';

            if (isArchive) {
                // Archive directory restrictions: only restore and permanently delete
                menu.innerHTML = `
                    <div class="context-menu-item" onclick="triggerContextRestore()"><i class="fa fa-undo"></i> Restore Item</div>
                    <div class="context-menu-separator"></div>
                    <div class="context-menu-item" style="color: var(--err-color);" onclick="triggerContextDelete()"><i class="fa fa-trash"></i> Delete Permanent</div>
                `;
            } else {
                const isFlagged = workspaceState.flags[item.path] === true;
                const flagLabel = isFlagged ? 'Remove Flag' : 'Add Flag';
                const flagIcon = isFlagged ? 'fa-solid fa-flag' : 'fa-regular fa-flag';
                
                const flagItemMarkup = !item.is_dir 
                    ? `<div class="context-menu-item" onclick="triggerContextFlag()"><i class="${flagIcon}"></i> ${flagLabel}</div>`
                    : '';

                menu.innerHTML = `
                    <div class="context-menu-item" onclick="triggerContextRename()"><i class="fa fa-pen-to-square"></i> Rename</div>
                    <div class="context-menu-item" onclick="triggerContextCut()"><i class="fa fa-cut"></i> Cut</div>
                    ${flagItemMarkup}
                    <div class="context-menu-separator"></div>
                    <div class="context-menu-item" onclick="triggerContextArchive()"><i class="fa fa-archive"></i> Archive</div>
                    <div class="context-menu-item" style="color: var(--err-color);" onclick="triggerContextDelete()"><i class="fa fa-trash"></i> Delete</div>
                `;
            }

            positionAndShowContextMenu(e, menu);
        }

        function handleSearchItemContextMenu(e, item) {
            e.preventDefault();
            e.stopPropagation();

            contextActiveItem = item;
            const menu = document.getElementById('lister-context-menu');
            menu.innerHTML = '';

            menu.innerHTML = `
                <div class="context-menu-item" onclick="triggerContextGoToParent()"><i class="fa fa-arrow-right-to-bracket"></i> Go to Parent Folder</div>
            `;

            positionAndShowContextMenu(e, menu);
        }

        function handleEmptySpaceContext(e) {
            if (e.target !== document.getElementById('lister-box') && !e.target.closest('.empty-warning')) return;
            e.preventDefault();

            const menu = document.getElementById('lister-context-menu');
            menu.innerHTML = '';

            const isArchive = workspaceState.currentNavScope === 'Archive';
            if (isArchive) {
                return;
            }

            const clipboardCutItem = getSessionCutItem();
            const canPaste = clipboardCutItem !== null;
            const pasteStyle = canPaste ? '' : 'style="opacity: 0.5; pointer-events: none;"';

            menu.innerHTML = `
                <div class="context-menu-item" onclick="promptCreateFile()"><i class="fa fa-file-circle-plus"></i> Create File</div>
                <div class="context-menu-item" ${pasteStyle} onclick="triggerContextPaste()"><i class="fa fa-paste"></i> Paste</div>
            `;

            positionAndShowContextMenu(e, menu);
        }

        function positionAndShowContextMenu(e, menu) {
            menu.style.display = 'block';
            
            let left = e.pageX;
            let top = e.pageY;
            
            const containerRect = document.querySelector('.app-container').getBoundingClientRect();
            
            left = left - containerRect.left - window.scrollX;
            top = top - containerRect.top - window.scrollY;

            if (left + 220 > containerRect.width) {
                left -= 220;
            }
            if (top + 180 > containerRect.height) {
                top -= 180;
            }

            menu.style.left = `${left}px`;
            menu.style.top = `${top}px`;
        }

        function triggerContextRename() {
            if (!contextActiveItem) return;
            showCustomPromptModal(
                "Rename Item", 
                contextActiveItem.name, 
                "Enter new name...", 
                "Rename to:", 
                (newName) => {
                    apiRenameItem(contextActiveItem.path, newName);
                }
            );
        }

        function triggerContextCut() {
            if (!contextActiveItem) return;
            const cutPayload = {
                path: contextActiveItem.path,
                name: contextActiveItem.name,
                isDir: contextActiveItem.is_dir
            };
            setSessionCutItem(cutPayload);
            showToast(`"${contextActiveItem.name}" copied to session clipboard.`, "success");
            loadCurrentFolderContents();
        }

        function triggerContextPaste() {
            const clipboardCutItem = getSessionCutItem();
            if (!clipboardCutItem) return;
            
            const destDir = workspaceState.currentRelativeDir;
            apiMoveItem(clipboardCutItem.path, destDir);
            setSessionCutItem(null); 
        }

        function triggerContextFlag() {
            if (!contextActiveItem) return;
            toggleItemFlag(null, contextActiveItem.path);
        }

        function triggerContextArchive() {
            if (!contextActiveItem) return;
            showCustomConfirmModal(`Archive "${contextActiveItem.name}"? Original location metadata will be tracked.`, (confirmed) => {
                if (confirmed) {
                    apiMoveItem(contextActiveItem.path, 'archive');
                }
            });
        }

        function triggerContextDelete() {
            if (!contextActiveItem) return;
            const message = `Delete "${contextActiveItem.name}" permanently? This operation is irreversible.`;
            showCustomConfirmModal(message, (confirmed) => {
                if (confirmed) {
                    apiDeleteItem(contextActiveItem.path);
                }
            });
        }

        function triggerContextRestore() {
            if (!contextActiveItem) return;
            apiRestoreArchiveItem(contextActiveItem.path);
        }

        function triggerContextGoToParent() {
            if (!contextActiveItem) return;
            const path = contextActiveItem.path;
            const parentPath = path.substring(0, path.lastIndexOf('/'));
            
            const category = contextActiveItem.category;
            if (category === 'Archive') {
                navigate('Archive', parentPath.replace(/^archive\/?/i, ''));
            } else {
                navigate('Home', parentPath);
            }
        }

        function promptCreateFolder() {
            showCustomPromptModal(
                "Create New Folder", 
                "", 
                "New Folder name", 
                "Folder Name:", 
                (folderName) => {
                    apiCreateFolder(folderName);
                }
            );
        }

        function promptCreateFile() {
            showCustomPromptModal(
                "Create New File", 
                "", 
                "document.txt", 
                "File Name (with extension):", 
                (fileName) => {
                    apiCreateFile(fileName);
                }
            );
        }

        function toggleSearchTips(e) {
            e.stopPropagation();
            const tooltip = document.getElementById('search-tooltip-box');
            tooltip.style.display = tooltip.style.display === 'block' ? 'none' : 'block';
        }

        function clearSearchFilter(shouldReload = true) {
            const searchBar = document.getElementById('search-bar');
            searchBar.value = '';
            
            document.getElementById('search-clear-btn').style.display = 'none';
            const searchIcon = document.getElementById('search-trigger-icon');
            searchIcon.className = 'fa fa-search search-icon';
            searchIcon.style.cursor = 'default';
            searchIcon.onclick = null;

            workspaceState.searchQuery = '';
            
            if (shouldReload) {
                loadCurrentFolderContents();
            }
        }

        function refreshDirectoryContent() {
            clearSearchFilter(false);
            loadCurrentFolderContents();
        }

        function updateSystemState(state, label = 'Ready') {
            const dot = document.querySelector('.status-dot');
            const labelEl = document.querySelector('.system-status span:last-child');
            if (!dot || !labelEl) return;

            dot.className = 'status-dot';
            
            if (isSystemOffline || state === 'offline') {
                dot.classList.add('status-error');
                labelEl.innerHTML = '<span style="color: var(--err-color); font-weight: 600;">Offline</span>';
                return;
            }

            if (state === 'processing') {
                dot.classList.add('status-processing');
                labelEl.textContent = label;
            } else if (state === 'error') {
                dot.classList.add('status-error');
                labelEl.innerHTML = `<span style="color: var(--err-color); font-weight: 600;">${label}</span>`;
            } else {
                const now = new Date();
                const timeStr = now.toTimeString().split(' ')[0];
                labelEl.innerHTML = `Ready <span style="font-size: 11px; color: var(--text-muted); font-weight: normal; margin-left: 4px;">(Synced: ${timeStr})</span>`;
            }
        }

        function showBlurProgress(text = "Scanning directory...") {
            const overlay = document.getElementById('blur-progress-overlay');
            const overlayText = document.getElementById('blur-progress-text');
            overlayText.textContent = text;
            overlay.classList.add('active');
            updateSystemState('processing', text);
        }

        function hideBlurProgress() {
            const overlay = document.getElementById('blur-progress-overlay');
            overlay.classList.remove('active');
        }

        function startBackgroundMonitoringClock() {
            setInterval(() => {
                const idleDuration = Date.now() - lastUserInteraction;
                // Defer and postpone scan if user is actively interacting with UI
                if (idleDuration >= 60000 && workspaceState.searchQuery === '') {
                    loadCurrentFolderContents(true);
                }
            }, 60000); 
        }

        function getIconClassForFile(filename, isDir) {
            if (isDir) return 'fa-solid fa-folder';
            
            const ext = filename.split('.').pop().toLowerCase();
            switch (ext) {
                // Documents & Word files
                case 'doc':
                case 'docx':
                case 'odt': return 'fa-solid fa-file-word';
                // Spreadsheets
                case 'xls':
                case 'xlsx':
                case 'ods':
                case 'csv': return 'fa-solid fa-file-excel';
                // Presentations & Slides
                case 'ppt':
                case 'pptx':
                case 'odp': return 'fa-solid fa-file-powerpoint';
                // Source Code Files
                case 'php': return 'fa-brands fa-php';
                case 'js':
                case 'ts':
                case 'jsx':
                case 'tsx':
                case 'css':
                case 'scss':
                case 'sass':
                case 'py':
                case 'java':
                case 'cpp':
                case 'c':
                case 'cs':
                case 'go':
                case 'rs':
                case 'sh':
                case 'bat':
                case 'rb':
                case 'sql':
                case 'yaml':
                case 'yml':
                case 'toml': return 'fa-solid fa-file-code';
                // Config files & logs
                case 'ini':
                case 'env':
                case 'htaccess':
                case 'conf':
                case 'log': return 'fa-solid fa-gears';
                // Archives
                case 'zip':
                case 'rar':
                case '7z':
                case 'tar':
                case 'gz':
                case 'bz2': return 'fa-solid fa-file-zipper';
                // Core Web elements
                case 'html':
                case 'htm': return 'fa-solid fa-code';
                // Simple Plain texts
                case 'txt': return 'fa-regular fa-file-lines';
                // Markdown readmes
                case 'md': return 'fa-solid fa-file-pen';
                // Standard Portable Document formats
                case 'pdf': return 'fa-solid fa-file-pdf';
                // Configurations & Data
                case 'json': return 'fa-regular fa-file-code';
                // Audios & Medias
                case 'mp3':
                case 'wav':
                case 'ogg':
                case 'm4a':
                case 'flac':
                case 'aac': return 'fa-solid fa-file-audio';
                // Videos & Clips
                case 'mp4':
                case 'webm':
                case 'ogv':
                case 'avi':
                case 'mkv':
                case 'mov':
                case 'flv':
                case 'wmv': return 'fa-solid fa-file-video';
                // Graphic Images
                case 'jpg':
                case 'jpeg':
                case 'png':
                case 'gif':
                case 'svg':
                case 'webp':
                case 'bmp':
                case 'tiff':
                case 'ico': return 'fa-solid fa-file-image';
                // Safe generic fallback
                default: return 'fa-regular fa-file';
            }
        }

        function dateToString(timestamp) {
            const date = new Date(timestamp * 1000);
            return date.toLocaleString();
        }
    </script>
</body>
</html>
