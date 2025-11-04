import functools
from typing import List, Dict, Any, Callable, Optional, Union
from enum import Enum
import inspect

class Role(Enum):
    """Standard roles for the application"""
    GUEST = "guest"
    USER = "user"
    MODERATOR = "moderator"
    ADMIN = "admin"
    SUPER_ADMIN = "super_admin"

class Permission(Enum):
    """Available permissions in the system"""
    READ = "read"
    WRITE = "write"
    DELETE = "delete"
    CREATE = "create"
    MANAGE_USERS = "manage_users"
    MANAGE_CONTENT = "manage_content"
    SYSTEM_CONFIG = "system_config"

class User:
    """User class representing an authenticated user"""
    
    def __init__(self, username: str, role: Role, permissions: List[Permission] = None):
        self.username = username
        self.role = role
        self.permissions = permissions or []
        self._active = True
    
    def has_permission(self, permission: Permission) -> bool:
        """Check if user has specific permission"""
        return permission in self.permissions
    
    def has_any_permission(self, permissions: List[Permission]) -> bool:
        """Check if user has any of the specified permissions"""
        return any(perm in self.permissions for perm in permissions)
    
    def has_all_permissions(self, permissions: List[Permission]) -> bool:
        """Check if user has all specified permissions"""
        return all(perm in self.permissions for perm in permissions)
    
    def is_active(self) -> bool:
        """Check if user account is active"""
        return self._active
    
    def deactivate(self):
        """Deactivate user account"""
        self._active = False
    
    def activate(self):
        """Activate user account"""
        self._active = True
    
    def __str__(self):
        return f"User({self.username}, {self.role.value})"

class AccessControlDecorator:
    """
    Advanced access control decorator with role-based and permission-based authorization
    """
    
    def __init__(self):
        # Define role hierarchy (higher index = higher privileges)
        self.role_hierarchy = {
            Role.GUEST: 0,
            Role.USER: 1,
            Role.MODERATOR: 2,
            Role.ADMIN: 3,
            Role.SUPER_ADMIN: 4
        }
        
        # Default role permissions
        self.default_role_permissions = {
            Role.GUEST: [Permission.READ],
            Role.USER: [Permission.READ, Permission.WRITE, Permission.CREATE],
            Role.MODERATOR: [Permission.READ, Permission.WRITE, Permission.CREATE, Permission.MANAGE_CONTENT],
            Role.ADMIN: [Permission.READ, Permission.WRITE, Permission.CREATE, Permission.DELETE, 
                        Permission.MANAGE_USERS, Permission.MANAGE_CONTENT],
            Role.SUPER_ADMIN: list(Permission)  # All permissions
        }
        
        # Audit log for security monitoring
        self.audit_log = []
    
    def _log_access_attempt(self, user: User, function_name: str, allowed: bool, reason: str = ""):
        """Log access attempts for security auditing"""
        log_entry = {
            'timestamp': self._get_timestamp(),
            'user': user.username,
            'role': user.role.value,
            'function': function_name,
            'allowed': allowed,
            'reason': reason
        }
        self.audit_log.append(log_entry)
        
        # Print for demonstration (in production, this would go to a proper logging system)
        status = "ALLOWED" if allowed else "DENIED"
        print(f"🔐 ACCESS {status}: {user.username} ({user.role.value}) -> {function_name} - {reason}")
    
    def _get_timestamp(self) -> str:
        """Get current timestamp for logging"""
        from datetime import datetime
        return datetime.now().isoformat()
    
    def _check_role_access(self, user: User, required_role: Role) -> bool:
        """Check if user's role meets or exceeds required role"""
        user_level = self.role_hierarchy.get(user.role, -1)
        required_level = self.role_hierarchy.get(required_role, float('inf'))
        return user_level >= required_level
    
    def _get_user_from_args(self, args: tuple) -> Optional[User]:
        """Extract User object from function arguments"""
        for arg in args:
            if isinstance(arg, User):
                return arg
        return None
    
    def role_required(self, required_role: Union[Role, str]):
        """
        Decorator that requires a specific role
        
        Args:
            required_role: Role enum or string representation of role
        """
        if isinstance(required_role, str):
            required_role = Role(required_role)
        
        def decorator(func):
            @functools.wraps(func)
            def wrapper(*args, **kwargs):
                # Extract user from arguments (handles both instance methods and static functions)
                user = self._get_user_from_args(args)
                
                if user is None:
                    self._log_access_attempt(User("unknown", Role.GUEST), func.__name__, False, "No user provided")
                    raise PermissionError("Access Denied: No user provided for authorization")
                
                # Check if user is active
                if not user.is_active():
                    self._log_access_attempt(user, func.__name__, False, "User account inactive")
                    raise PermissionError(f"Access Denied: User account is inactive")
                
                # Check role access
                if not self._check_role_access(user, required_role):
                    self._log_access_attempt(user, func.__name__, False, 
                                           f"Required role: {required_role.value}")
                    raise PermissionError(
                        f"Access Denied: {required_role.value} role required. "
                        f"Current role: {user.role.value}"
                    )
                
                self._log_access_attempt(user, func.__name__, True, 
                                       f"Role requirement met: {required_role.value}")
                return func(*args, **kwargs)
            return wrapper
        return decorator
    
    def permission_required(self, required_permission: Union[Permission, str]):
        """
        Decorator that requires a specific permission
        
        Args:
            required_permission: Permission enum or string representation
        """
        if isinstance(required_permission, str):
            required_permission = Permission(required_permission)
        
        def decorator(func):
            @functools.wraps(func)
            def wrapper(*args, **kwargs):
                # Extract user from arguments
                user = self._get_user_from_args(args)
                
                if user is None:
                    self._log_access_attempt(User("unknown", Role.GUEST), func.__name__, False, "No user provided")
                    raise PermissionError("Access Denied: No user provided for authorization")
                
                # Check if user is active
                if not user.is_active():
                    self._log_access_attempt(user, func.__name__, False, "User account inactive")
                    raise PermissionError(f"Access Denied: User account is inactive")
                
                # Check permission
                if not user.has_permission(required_permission):
                    self._log_access_attempt(user, func.__name__, False, 
                                           f"Required permission: {required_permission.value}")
                    raise PermissionError(
                        f"Access Denied: {required_permission.value} permission required. "
                        f"User permissions: {[p.value for p in user.permissions]}"
                    )
                
                self._log_access_attempt(user, func.__name__, True, 
                                       f"Permission requirement met: {required_permission.value}")
                return func(*args, **kwargs)
            return wrapper
        return decorator
    
    def any_permission_required(self, permissions: List[Union[Permission, str]]):
        """
        Decorator that requires any of the specified permissions
        
        Args:
            permissions: List of Permission enums or string representations
        """
        permission_objs = [Permission(p) if isinstance(p, str) else p for p in permissions]
        
        def decorator(func):
            @functools.wraps(func)
            def wrapper(*args, **kwargs):
                user = self._get_user_from_args(args)
                
                if user is None:
                    self._log_access_attempt(User("unknown", Role.GUEST), func.__name__, False, "No user provided")
                    raise PermissionError("Access Denied: No user provided for authorization")
                
                if not user.is_active():
                    self._log_access_attempt(user, func.__name__, False, "User account inactive")
                    raise PermissionError(f"Access Denied: User account is inactive")
                
                if not user.has_any_permission(permission_objs):
                    self._log_access_attempt(user, func.__name__, False, 
                                           f"Required any permission: {[p.value for p in permission_objs]}")
                    raise PermissionError(
                        f"Access Denied: Any of {[p.value for p in permission_objs]} permissions required. "
                        f"User permissions: {[p.value for p in user.permissions]}"
                    )
                
                self._log_access_attempt(user, func.__name__, True, 
                                       f"Any permission requirement met: {[p.value for p in permission_objs]}")
                return func(*args, **kwargs)
            return wrapper
        return decorator
    
    def all_permissions_required(self, permissions: List[Union[Permission, str]]):
        """
        Decorator that requires all specified permissions
        
        Args:
            permissions: List of Permission enums or string representations
        """
        permission_objs = [Permission(p) if isinstance(p, str) else p for p in permissions]
        
        def decorator(func):
            @functools.wraps(func)
            def wrapper(*args, **kwargs):
                user = self._get_user_from_args(args)
                
                if user is None:
                    self._log_access_attempt(User("unknown", Role.GUEST), func.__name__, False, "No user provided")
                    raise PermissionError("Access Denied: No user provided for authorization")
                
                if not user.is_active():
                    self._log_access_attempt(user, func.__name__, False, "User account inactive")
                    raise PermissionError(f"Access Denied: User account is inactive")
                
                if not user.has_all_permissions(permission_objs):
                    self._log_access_attempt(user, func.__name__, False, 
                                           f"Required all permissions: {[p.value for p in permission_objs]}")
                    raise PermissionError(
                        f"Access Denied: All of {[p.value for p in permission_objs]} permissions required. "
                        f"User permissions: {[p.value for p in user.permissions]}"
                    )
                
                self._log_access_attempt(user, func.__name__, True, 
                                       f"All permissions requirement met: {[p.value for p in permission_objs]}")
                return func(*args, **kwargs)
            return wrapper
        return decorator
    
    def custom_validator(self, validator_func: Callable[[User], bool]):
        """
        Decorator that uses a custom validation function
        
        Args:
            validator_func: Function that takes a User and returns bool
        """
        def decorator(func):
            @functools.wraps(func)
            def wrapper(*args, **kwargs):
                user = self._get_user_from_args(args)
                
                if user is None:
                    self._log_access_attempt(User("unknown", Role.GUEST), func.__name__, False, "No user provided")
                    raise PermissionError("Access Denied: No user provided for authorization")
                
                if not user.is_active():
                    self._log_access_attempt(user, func.__name__, False, "User account inactive")
                    raise PermissionError(f"Access Denied: User account is inactive")
                
                if not validator_func(user):
                    self._log_access_attempt(user, func.__name__, False, "Custom validation failed")
                    raise PermissionError(f"Access Denied: Custom validation failed")
                
                self._log_access_attempt(user, func.__name__, True, "Custom validation passed")
                return func(*args, **kwargs)
            return wrapper
        return decorator
    
    def get_audit_log(self, user_filter: str = None, function_filter: str = None) -> List[Dict]:
        """Get filtered audit log entries"""
        filtered_log = self.audit_log
        
        if user_filter:
            filtered_log = [entry for entry in filtered_log if user_filter.lower() in entry['user'].lower()]
        
        if function_filter:
            filtered_log = [entry for entry in filtered_log if function_filter.lower() in entry['function'].lower()]
        
        return filtered_log
    
    def clear_audit_log(self):
        """Clear the audit log"""
        self.audit_log.clear()

# Create global access control instance
access_control = AccessControlDecorator()

# Simplified decorators for common use
def role_required(role: Union[Role, str]):
    return access_control.role_required(role)

def permission_required(permission: Union[Permission, str]):
    return access_control.permission_required(permission)

def any_permission_required(permissions: List[Union[Permission, str]]):
    return access_control.any_permission_required(permissions)

def all_permissions_required(permissions: List[Union[Permission, str]]):
    return access_control.all_permissions_required(permissions)

def custom_validator(validator_func: Callable[[User], bool]):
    return access_control.custom_validator(validator_func)

# Example usage with different access control scenarios
class ContentManagementSystem:
    """Example CMS with various protected operations"""
    
    @role_required(Role.USER)
    def create_post(self, user: User, title: str, content: str) -> str:
        return f"Post '{title}' created successfully by {user.username}"
    
    @role_required(Role.MODERATOR)
    def edit_any_post(self, user: User, post_id: str, new_content: str) -> str:
        return f"Post {post_id} edited by moderator {user.username}"
    
    @role_required(Role.ADMIN)
    def delete_user(self, user: User, target_username: str) -> str:
        return f"User {target_username} has been deleted by admin {user.username}"
    
    @permission_required(Permission.MANAGE_CONTENT)
    def moderate_comments(self, user: User, comment_id: str) -> str:
        return f"Comment {comment_id} moderated by {user.username}"
    
    @any_permission_required([Permission.DELETE, Permission.MANAGE_USERS])
    def remove_content(self, user: User, content_id: str) -> str:
        return f"Content {content_id} removed by {user.username}"
    
    @all_permissions_required([Permission.WRITE, Permission.CREATE])
    def publish_article(self, user: User, article_id: str) -> str:
        return f"Article {article_id} published by {user.username}"
    
    @custom_validator(lambda user: user.username.startswith('admin_'))
    def system_maintenance(self, user: User) -> str:
        return f"System maintenance performed by {user.username}"

# Static functions (non-class methods) example
@role_required(Role.ADMIN)
def system_shutdown(user: User) -> str:
    return f"System shutdown initiated by {user.username}"

@permission_required(Permission.MANAGE_USERS)
def create_new_user(admin_user: User, new_username: str, new_role: Role) -> str:
    return f"User {new_username} created with role {new_role.value} by {admin_user.username}"

# Demo functions
def demo_basic_role_control():
    """Demonstrate basic role-based access control"""
    print("=== BASIC ROLE-BASED ACCESS CONTROL ===")
    
    # Create users with different roles
    guest_user = User("guest_user", Role.GUEST)
    regular_user = User("regular_user", Role.USER)
    moderator_user = User("moderator_user", Role.MODERATOR)
    admin_user = User("admin_user", Role.ADMIN)
    
    cms = ContentManagementSystem()
    
    # Test different access scenarios
    print("\n1. Creating posts:")
    try:
        result = cms.create_post(regular_user, "My First Post", "Hello World!")
        print(f"   ✅ {result}")
    except PermissionError as e:
        print(f"   ❌ {e}")
    
    try:
        result = cms.create_post(guest_user, "Guest Post", "Should fail")
        print(f"   ✅ {result}")
    except PermissionError as e:
        print(f"   ❌ {e}")
    
    print("\n2. Administrative functions:")
    try:
        result = cms.delete_user(admin_user, "spam_user")
        print(f"   ✅ {result}")
    except PermissionError as e:
        print(f"   ❌ {e}")
    
    try:
        result = cms.delete_user(moderator_user, "spam_user")
        print(f"   ✅ {result}")
    except PermissionError as e:
        print(f"   ❌ {e}")
    
    print("\n3. Static functions:")
    try:
        result = system_shutdown(admin_user)
        print(f"   ✅ {result}")
    except PermissionError as e:
        print(f"   ❌ {e}")
    
    try:
        result = system_shutdown(regular_user)
        print(f"   ✅ {result}")
    except PermissionError as e:
        print(f"   ❌ {e}")

def demo_permission_based_control():
    """Demonstrate permission-based access control"""
    print("\n=== PERMISSION-BASED ACCESS CONTROL ===")
    
    # Create users with specific permissions
    content_manager = User("content_mgr", Role.USER, [
        Permission.READ, Permission.WRITE, Permission.MANAGE_CONTENT
    ])
    
    power_user = User("power_user", Role.USER, [
        Permission.READ, Permission.WRITE, Permission.CREATE, Permission.DELETE
    ])
    
    limited_user = User("limited_user", Role.USER, [Permission.READ])
    
    cms = ContentManagementSystem()
    
    print("\n1. Content moderation:")
    try:
        result = cms.moderate_comments(content_manager, "comment_123")
        print(f"   ✅ {result}")
    except PermissionError as e:
        print(f"   ❌ {e}")
    
    try:
        result = cms.moderate_comments(limited_user, "comment_123")
        print(f"   ✅ {result}")
    except PermissionError as e:
        print(f"   ❌ {e}")
    
    print("\n2. Complex permission requirements:")
    try:
        result = cms.remove_content(power_user, "spam_post")
        print(f"   ✅ {result}")
    except PermissionError as e:
        print(f"   ❌ {e}")
    
    try:
        result = cms.publish_article(content_manager, "article_456")
        print(f"   ✅ {result}")
    except PermissionError as e:
        print(f"   ❌ {e}")
    
    print("\n3. User management:")
    try:
        result = create_new_user(content_manager, "new_user", Role.USER)
        print(f"   ✅ {result}")
    except PermissionError as e:
        print(f"   ❌ {e}")

def demo_advanced_features():
    """Demonstrate advanced access control features"""
    print("\n=== ADVANCED ACCESS CONTROL FEATURES ===")
    
    # Create test users
    admin_user = User("admin_john", Role.ADMIN)
    custom_admin = User("admin_special", Role.USER)  # Regular role but special username
    inactive_user = User("inactive_user", Role.ADMIN)
    inactive_user.deactivate()
    
    cms = ContentManagementSystem()
    
    print("\n1. Custom validation:")
    try:
        result = cms.system_maintenance(custom_admin)
        print(f"   ✅ {result}")
    except PermissionError as e:
        print(f"   ❌ {e}")
    
    try:
        result = cms.system_maintenance(admin_user)
        print(f"   ✅ {result}")
    except PermissionError as e:
        print(f"   ❌ {e}")
    
    print("\n2. Inactive user handling:")
    try:
        result = cms.create_post(inactive_user, "Test", "Content")
        print(f"   ✅ {result}")
    except PermissionError as e:
        print(f"   ❌ {e}")
    
    print("\n3. No user provided:")
    try:
        # This should fail because no user is provided
        result = cms.create_post("invalid_arg", "Test", "Content")
        print(f"   ✅ {result}")
    except PermissionError as e:
        print(f"   ❌ {e}")

def demo_audit_logging():
    """Demonstrate audit logging capabilities"""
    print("\n=== AUDIT LOGGING ===")
    
    # Clear previous logs
    access_control.clear_audit_log()
    
    # Generate some access attempts
    users = [
        User("guest", Role.GUEST),
        User("user1", Role.USER),
        User("moderator1", Role.MODERATOR),
        User("admin1", Role.ADMIN)
    ]
    
    cms = ContentManagementSystem()
    
    # Generate various access attempts
    operations = [
        (cms.create_post, "Creating post"),
        (cms.edit_any_post, "Editing post"),
        (cms.delete_user, "Deleting user"),
        (cms.moderate_comments, "Moderating comments")
    ]
    
    for user in users:
        for operation, description in operations:
            try:
                if operation == cms.create_post:
                    operation(user, "Test Post", "Content")
                elif operation == cms.edit_any_post:
                    operation(user, "post_123", "New content")
                elif operation == cms.delete_user:
                    operation(user, "target_user")
                elif operation == cms.moderate_comments:
                    operation(user, "comment_456")
            except PermissionError:
                pass  # Expected for some combinations
    
    print("\nAudit Log Summary:")
    audit_log = access_control.get_audit_log()
    for entry in audit_log[-10:]:  # Show last 10 entries
        status = "✅ ALLOWED" if entry['allowed'] else "❌ DENIED"
        print(f"  {entry['timestamp'][11:19]} {status:12} {entry['user']:15} -> {entry['function']:20} {entry['reason']}")

def interactive_access_demo():
    """Interactive demonstration of access control"""
    print("\n=== INTERACTIVE ACCESS CONTROL DEMO ===")
    
    # Create sample users
    sample_users = {
        '1': User("guest_user", Role.GUEST),
        '2': User("regular_user", Role.USER),
        '3': User("moderator_user", Role.MODERATOR),
        '4': User("admin_user", Role.ADMIN),
        '5': User("special_user", Role.USER, [Permission.READ, Permission.WRITE, Permission.MANAGE_CONTENT])
    }
    
    cms = ContentManagementSystem()
    
    operations = {
        '1': ("Create Post", cms.create_post),
        '2': ("Edit Any Post", cms.edit_any_post),
        '3': ("Delete User", cms.delete_user),
        '4': ("Moderate Comments", cms.moderate_comments),
        '5': ("Remove Content", cms.remove_content),
        '6': ("System Maintenance", cms.system_maintenance),
        '7': ("System Shutdown", system_shutdown),
        '8': ("Create New User", create_new_user)
    }
    
    while True:
        print("\nAvailable Users:")
        for key, user in sample_users.items():
            status = "ACTIVE" if user.is_active() else "INACTIVE"
            permissions = f" ({[p.value for p in user.permissions]})" if user.permissions else ""
            print(f"  {key}. {user.username} ({user.role.value}) {status}{permissions}")
        
        print("\nAvailable Operations:")
        for key, (name, _) in operations.items():
            print(f"  {key}. {name}")
        print("  9. Show Audit Log")
        print("  0. Exit")
        
        user_choice = input("\nSelect user (1-5): ").strip()
        if user_choice == '0':
            break
        if user_choice == '9':
            audit_log = access_control.get_audit_log()
            print(f"\nRecent Audit Entries ({len(audit_log)} total):")
            for entry in audit_log[-5:]:
                status = "✅ ALLOWED" if entry['allowed'] else "❌ DENIED"
                print(f"  {entry['user']:15} -> {entry['function']:20} {status}")
            continue
        
        op_choice = input("Select operation (1-8): ").strip()
        if op_choice == '0':
            break
        
        if user_choice in sample_users and op_choice in operations:
            user = sample_users[user_choice]
            op_name, operation = operations[op_choice]
            
            print(f"\nAttempting: {op_name} as {user.username}...")
            
            try:
                # Call the appropriate operation with appropriate parameters
                if operation == cms.create_post:
                    result = operation(user, "Test Post", "Sample Content")
                elif operation == cms.edit_any_post:
                    result = operation(user, "post_123", "Updated Content")
                elif operation == cms.delete_user:
                    result = operation(user, "target_user")
                elif operation == cms.moderate_comments:
                    result = operation(user, "comment_456")
                elif operation == cms.remove_content:
                    result = operation(user, "content_789")
                elif operation == cms.system_maintenance:
                    result = operation(user)
                elif operation == system_shutdown:
                    result = operation(user)
                elif operation == create_new_user:
                    result = operation(user, "new_user", Role.USER)
                
                print(f"✅ SUCCESS: {result}")
            except PermissionError as e:
                print(f"❌ PERMISSION DENIED: {e}")
        else:
            print("Invalid selection!")

if __name__ == "__main__":
    # Run all demonstrations
    demo_basic_role_control()
    demo_permission_based_control()
    demo_advanced_features()
    demo_audit_logging()
    
    # Uncomment to try interactive mode
    # interactive_access_demo()